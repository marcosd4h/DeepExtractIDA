"""Static AST gates enforcing zero deprecated IDA 9.5 calls outside ida_compat.py
and zero reintroduced naive heuristics in refactored structural modules.
"""

import ast
import pathlib
import re


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DEEP_EXTRACT = REPO_ROOT / "deep_extract"
IDA_95_PYTHON = pathlib.Path(r"C:\Program Files\IDA Professional 9.5\python")

# Committed snapshot of IDA 9.5 _ida_deprecated symbols + deprecated-wrapping idautils helpers.
# Augmented dynamically from installed IDA 9.5 python/ida_*.py when present on disk.
BANNED_DIRECT_CALLS = {
    ("ida_funcs", "get_func"),
    ("ida_funcs", "getn_func"),
    ("ida_funcs", "get_prev_func"),
    ("ida_funcs", "get_next_func"),
    ("ida_funcs", "get_func_ranges"),
    ("ida_funcs", "reanalyze_function"),
    ("ida_funcs", "calc_func_size"),
    ("ida_funcs", "calc_thunk_func_target"),
    ("ida_funcs", "get_func_chunknum"),
    ("ida_funcs", "func_contains"),
    ("ida_segment", "getseg"),
    ("ida_segment", "getnseg"),
    ("ida_segment", "get_next_seg"),
    ("ida_segment", "get_prev_seg"),
    ("ida_segment", "get_first_seg"),
    ("ida_segment", "get_last_seg"),
    ("ida_segment", "get_segm_by_name"),
    ("ida_segment", "get_segm_name"),
    ("ida_segment", "get_segm_class"),
    ("ida_frame", "get_func_frame"),
    ("ida_frame", "get_frame_part"),
    ("ida_frame", "frame_off_retaddr"),
    ("ida_frame", "frame_off_args"),
    ("ida_frame", "frame_off_lvars"),
    ("ida_frame", "frame_off_savregs"),
    ("ida_frame", "build_stkvar_xrefs"),
    ("ida_frame", "calc_stkvar_struc_offset"),
    ("ida_xref", "has_external_refs"),
    ("ida_hexrays", "decompile_func"),
    ("ida_gdl", "FlowChart"),
    # Transitive deprecated wrappers in idautils.py (call get_func / get_next_func in 9.5)
    ("idautils", "FuncItems"),
    ("idautils", "Functions"),
    ("idautils", "Chunks"),
}


def _discover_live_95_deprecated() -> set:
    found = set(BANNED_DIRECT_CALLS)
    if not IDA_95_PYTHON.is_dir():
        return found
    pat = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*ida_idaapi\._ida_deprecated\(", re.M)
    for pyf in IDA_95_PYTHON.glob("ida_*.py"):
        mod = pyf.stem
        text = pyf.read_text(encoding="utf-8", errors="ignore")
        for m in pat.finditer(text):
            found.add((mod, m.group(1)))
    return found


def _iter_plugin_py_files():
    yield REPO_ROOT / "main.py"
    for p in sorted(DEEP_EXTRACT.rglob("*.py")):
        if "deps" in p.parts:
            continue
        if p.name == "ida_compat.py":
            continue
        yield p


def test_no_deprecated_ida_calls_outside_ida_compat():
    banned = _discover_live_95_deprecated()
    violations = []
    for path in _iter_plugin_py_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        # Track module aliases (e.g. import ida_segment as _ida_segment)
        aliases = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    aliases[alias.asname or alias.name] = alias.name
            elif isinstance(node, ast.ImportFrom) and node.module:
                for alias in node.names:
                    local = alias.asname or alias.name
                    if (node.module, alias.name) in banned:
                        violations.append(f"{path.relative_to(REPO_ROOT)}:{node.lineno} imports deprecated {node.module}.{alias.name}")

        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if isinstance(node.func.value, ast.Name):
                    mod = aliases.get(node.func.value.id, node.func.value.id)
                    attr = node.func.attr
                    if (mod, attr) in banned:
                        violations.append(f"{path.relative_to(REPO_ROOT)}:{node.lineno} calls deprecated {mod}.{attr}()")
    assert not violations, "Direct deprecated IDA API calls found outside ida_compat.py:\n" + "\n".join(violations)


def test_structural_hygiene_no_reintroduced_name_heuristics():
    """Verify retired segment-name and symbol-name heuristics stay out of refactored modules."""
    target_files = [
        DEEP_EXTRACT / "validation.py",
        DEEP_EXTRACT / "xref_analysis.py",
        DEEP_EXTRACT / "indirect_call_analysis.py",
        DEEP_EXTRACT / "rtti_inventory.py",
        DEEP_EXTRACT / "stack_analysis.py",
    ]
    forbidden_snippets = [
        "dummy_patterns",
        "api_patterns",
        "'CreateFile', 'RegOpenKey', 'GetModuleHandle'",
        "'byte_', 'word_', 'dword_', 'unk_data'",
        "'import' in name.lower()",
        "'import' in resolved_name.lower()",
        "[.rdata",
        "['.rdata', '.rodata'",
        '[\".rdata\", \".rodata\"',
        "SWI_RELADDR",
        "calc_thunk_target",
        "FUNC_EH",
    ]
    violations = []
    for path in target_files:
        text = path.read_text(encoding="utf-8")
        for snippet in forbidden_snippets:
            if snippet in text:
                violations.append(f"{path.relative_to(REPO_ROOT)} contains forbidden heuristic snippet: {snippet!r}")
    assert not violations, "Reintroduced heuristics detected:\n" + "\n".join(violations)
