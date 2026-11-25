"""SDK contract oracle test validating deep_extract/ida_compat.py against committed
IDA 9.2 and 9.5 contracts (plus live drift checks when local SDK files exist on disk).
"""

import ast
import json
import pathlib
import re


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
CONTRACT_FILE = REPO_ROOT / "tests" / "fixtures" / "ida_sdk_contracts.json"
IDA_COMPAT_FILE = REPO_ROOT / "deep_extract" / "ida_compat.py"
LOCAL_92_SDK = REPO_ROOT / "references" / "ida_python"
INSTALLED_95_SDK = pathlib.Path(r"C:\Program Files\IDA Professional 9.5\python")


def _load_contracts():
    return json.loads(CONTRACT_FILE.read_text(encoding="utf-8"))


def _verify_sdk_dir_against_contract(sdk_dir: pathlib.Path, contract: dict, label: str):
    missing = []
    for mod, funcs in contract.get("module_functions", {}).items():
        mod_file = sdk_dir / f"{mod}.py"
        assert mod_file.is_file(), f"{label} missing module file {mod_file}"
        tree = ast.parse(mod_file.read_text(encoding="utf-8", errors="ignore"))
        top_defs = {n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
        top_assigns = set()
        for n in tree.body:
            if isinstance(n, ast.Assign):
                for t in n.targets:
                    if isinstance(t, ast.Name):
                        top_assigns.add(t.id)
        avail = top_defs | top_assigns
        for fn in funcs:
            if fn not in avail:
                missing.append(f"{label}: {mod}.{fn}")

    for cls_spec, methods in contract.get("class_methods", {}).items():
        mod, cls_name = cls_spec.split(".", 1)
        mod_file = sdk_dir / f"{mod}.py"
        tree = ast.parse(mod_file.read_text(encoding="utf-8", errors="ignore"))
        cls_map = {n.name: n for n in tree.body if isinstance(n, ast.ClassDef)}
        if cls_name not in cls_map:
            missing.append(f"{label}: class {cls_spec}")
            continue
        # Collect methods across the class and any in-module base classes (e.g. func_entry_info_t(fchunk_info_t))
        cls_members = set()
        queue = [cls_name]
        visited = set()
        while queue:
            cur = queue.pop()
            if cur in visited or cur not in cls_map:
                continue
            visited.add(cur)
            cnode = cls_map[cur]
            cls_members.update(n.name for n in cnode.body if isinstance(n, ast.FunctionDef))
            for b in cnode.bases:
                if isinstance(b, ast.Name):
                    queue.append(b.id)
        for m in methods:
            if m not in cls_members:
                missing.append(f"{label}: {cls_spec}.{m}")

    for mod, consts in contract.get("constants", {}).items():
        mod_file = sdk_dir / f"{mod}.py"
        text = mod_file.read_text(encoding="utf-8", errors="ignore")
        for c in consts:
            if not re.search(rf"\b{re.escape(c)}\b", text):
                missing.append(f"{label}: constant {mod}.{c}")

    assert not missing, f"SDK contract drift detected for {label}:\n" + "\n".join(missing)


def test_ida_compat_enforces_95_flag_and_iterator_contracts():
    src = IDA_COMPAT_FILE.read_text(encoding="utf-8")
    contracts = _load_contracts()
    for flag in contracts["sdk_95"]["call_flag_contracts"]["ida_segment.get_segment_info"]:
        assert flag in src, f"ida_compat.py must pass {flag} to get_segment_info()"
    assert ".next_head()" in src, "ida_compat.py must advance function_item_iterator_t with .next_head()"
    assert ".next_addr()" not in src, "ida_compat.py must not advance function_item_iterator_t byte-by-byte"
    assert "rangeset_t" in src, "ida_compat.py must pass rangeset_t to get_func_ranges*"
    assert "GSI_NAME" in src and "GSI_SCLASS" in src


def test_sdk_oracle_live_drift_check_when_sdks_present():
    contracts = _load_contracts()
    if INSTALLED_95_SDK.is_dir():
        _verify_sdk_dir_against_contract(INSTALLED_95_SDK, contracts["sdk_95"], "IDA 9.5")
    if LOCAL_92_SDK.is_dir():
        _verify_sdk_dir_against_contract(LOCAL_92_SDK, contracts["sdk_92"], "IDA 9.2")
