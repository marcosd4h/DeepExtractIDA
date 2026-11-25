"""Targeted regression tests for accuracy bugs uncovered by live multi-binary audit."""

import importlib.util
import json
import pathlib
import struct
import sys
import types
from unittest import mock

import pytest

from deep_extract import constants
from deep_extract.asm_generator import AsmGenerator
from deep_extract.cpp_generator import CppGenerator

_DEEP = pathlib.Path(__file__).resolve().parent.parent / "deep_extract"
_BADADDR = 0xFFFFFFFFFFFFFFFF


def _load_ida_bound_module(filename: str, mod_alias: str, extra_mocks: dict = None):
    """Load an IDA-bound module under test-scoped IDA module stubs."""
    stub_names = [
        "ida_allins", "ida_auto", "ida_bytes", "ida_dbg", "ida_entry",
        "ida_frame", "ida_funcs", "ida_gdl", "ida_hexrays", "ida_ida",
        "ida_idaapi", "ida_idp", "ida_kernwin", "ida_lines", "ida_loader",
        "ida_nalt", "ida_name", "ida_netnode", "ida_problems", "ida_pro",
        "ida_range", "ida_segment", "ida_strlist", "ida_struct", "ida_tryblks",
        "ida_typeinf", "ida_ua", "ida_xref", "idaapi", "idc", "idautils",
    ]
    mods = {}
    for name in stub_names:
        m = types.ModuleType(name)
        m.BADADDR = _BADADDR
        mods[name] = m
    mods["ida_idaapi"].BADADDR = _BADADDR
    mods["ida_pro"].IDA_SDK_VERSION = 950
    mods["ida_idp"].PLFM_386 = 0
    mods["ida_idp"].ph_get_id = lambda: 0
    mods["ida_segment"].SEG_XTRN = 1
    if extra_mocks:
        mods.update(extra_mocks)

    with mock.patch.dict(sys.modules, mods):
        # Load isolated ida_compat inside same mocked context
        compat_name = f"deep_extract._test_compat_{mod_alias}"
        compat_spec = importlib.util.spec_from_file_location(compat_name, str(_DEEP / "ida_compat.py"))
        compat_mod = importlib.util.module_from_spec(compat_spec)
        compat_spec.loader.exec_module(compat_mod)
        mods["deep_extract.ida_compat"] = compat_mod

        with mock.patch.dict(sys.modules, {"deep_extract.ida_compat": compat_mod}):
            full_name = f"deep_extract._test_{mod_alias}"
            sys.modules.pop(full_name, None)
            spec = importlib.util.spec_from_file_location(full_name, str(_DEEP / filename))
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod, compat_mod


# ---------------------------------------------------------------------------
# 1. constants.is_dangerous_api: 32-bit x86 stdcall (x,...) & cdecl _ prefixes
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name", [
    "HeapAlloc(x,x,x)",
    "RegOpenKeyExW(x,x,x,x,x)",
    "CreateFileW(x,x,x,x,x,x,x)",
    "__imp_HeapAlloc(x,x,x)",
    "_memcpy",
    "_memset",
    "__imp__memcpy",
    "WPP_SF_s",
    "LocalAlloc",
])
def test_is_dangerous_api_x86_and_x64_names(name):
    assert constants.is_dangerous_api(name) is True


@pytest.mark.parametrize("name", [
    "",
    "GetLastError()",
    "my_safe_helper(x,x)",
    "_not_dangerous_func",
])
def test_is_dangerous_api_safe_names(name):
    assert constants.is_dangerous_api(name) is False


# ---------------------------------------------------------------------------
# 2. AsmGenerator._format_strings escapes \r, \n, \t (single-line ; Strings:)
# ---------------------------------------------------------------------------

def test_asm_format_strings_escapes_newlines():
    out = AsmGenerator._format_strings([
        {"value": "Invalid handle to backup button\n"},
        {"value": "col1\tcol2\r\n"},
    ])
    assert "\n" not in out
    assert "\r" not in out
    assert '\\n"' in out
    assert "\\t" in out
    assert "\\r\\n" in out


# ---------------------------------------------------------------------------
# 3. CppGenerator._wrap_cpp_code_lines preserves multiline C++ string literals
# ---------------------------------------------------------------------------

def test_cpp_wrap_preserves_escaped_newline_inside_multiline_code():
    cpp = (
        "void __fastcall BuildList(void *this)\n"
        "{\n"
        '  OutputDebugStringW(L"Invalid handle to backup button\\n");\n'
        '  MyWriteConsole(L"\\n", 1);\n'
        "}\n"
    )
    lines = CppGenerator._wrap_cpp_code_lines(cpp)
    assert any(r'L"Invalid handle to backup button\n"' in ln for ln in lines)
    assert any(r'MyWriteConsole(L"\n", 1);' in ln for ln in lines)
    for ln in lines:
        assert ln.count('"') % 2 == 0, f"Broken string literal in line: {ln!r}"


def test_cpp_wrap_legacy_single_line_escaped_newlines_still_expand():
    assert CppGenerator._wrap_cpp_code_lines("a\\nb") == ["a", "b"]


# ---------------------------------------------------------------------------
# 4. AsmGenerator.merge_into_function_index preserves function_id <-> address
# ---------------------------------------------------------------------------

def test_asm_merge_matches_address_by_function_id(tmp_path):
    index_path = tmp_path / "function_index.json"
    index_path.write_text(
        json.dumps({
            "operator new": {
                "files": ["mod_standalone_group_1.cpp"],
                "function_id": 44,
                "has_decompiled": True,
                "library": "CRT",
            }
        }),
        encoding="utf-8",
    )

    gen = AsmGenerator(output_dir=tmp_path, module_name="mod")
    asm_index = {}
    gen._index_functions(
        [
            {"function_name": "operator new", "mangled_name": "??2@YAPEAX_KAEBUnothrow_t@std@@@Z",
             "function_id": 39, "function_address": 0x180001C90, "assembly_code": "ret"},
            {"function_name": "operator new", "mangled_name": "??2@YAPEAX_K@Z",
             "function_id": 44, "function_address": 0x180001E9C, "assembly_code": "ret"},
        ],
        "mod_crt_group_1.asm",
        asm_index,
        is_library=True,
    )
    gen.merge_into_function_index(asm_index)

    merged = json.loads(index_path.read_text(encoding="utf-8"))
    assert merged["operator new"]["function_id"] == 44
    assert merged["operator new"]["address"] == "0x180001E9C"


# ---------------------------------------------------------------------------
# 5. Rich header XOR-encrypted DanS parsing & zero stale errors
# ---------------------------------------------------------------------------

def test_rich_header_manual_parser_finds_xor_encrypted_dans():
    name_ext_stub = types.ModuleType("deep_extract.name_extraction")
    name_ext_stub.get_raw_long_function_name = lambda n: (n, n)
    name_ext_stub.get_extended_function_signature = lambda ea: ""
    pe_meta, _ = _load_ida_bound_module(
        "pe_metadata.py",
        "pe_metadata_rich",
        extra_mocks={"deep_extract.name_extraction": name_ext_stub},
    )

    key = 0x12345678
    dans_enc = struct.pack("<I", 0x536E6144 ^ key)
    pad = struct.pack("<III", key, key, key)
    comp_id = (0x0104 << 16) | 33000
    entry = struct.pack("<II", comp_id ^ key, 7 ^ key)
    rich_tail = b"Rich" + struct.pack("<I", key)
    pe_bytes = b"MZ" + b"\x00" * 0x7E + dans_enc + pad + entry + rich_tail + b"\x00" * 64

    fake_pe = types.SimpleNamespace(__data__=pe_bytes)
    parsed = pe_meta._parse_rich_header_manually(fake_pe)
    assert parsed["present"] is True
    assert parsed["valid"] is True
    assert parsed["checksum"] == key
    assert len(parsed["entries"]) == 1
    assert parsed["entries"][0]["product_id"] == 0x0104
    assert parsed["entries"][0]["build"] == 33000
    assert parsed["entries"][0]["count"] == 7
    assert parsed["errors"] == []


# ---------------------------------------------------------------------------
# 6. stack_analysis._format_tryblk_range never emits BADADDR & FuncInfo.size
# ---------------------------------------------------------------------------

def test_format_tryblk_range_clamps_badaddr():
    stack_mod, compat_mod = _load_ida_bound_module("stack_analysis.py", "stack_tryblk")
    fake_rng = types.SimpleNamespace(start_ea=0x140001000, end_ea=_BADADDR)

    fi = compat_mod.FuncInfo(start_ea=0x140001000, end_ea=0x140001040, flags=0)
    assert fi.size == 0x40

    compat_mod.get_func_info = lambda ea: fi
    assert stack_mod._format_tryblk_range(fake_rng) == ["0x140001000", "0x140001040"]

    compat_mod.get_func_info = lambda ea: None
    assert stack_mod._format_tryblk_range(fake_rng) == ["0x140001000", None]


# ---------------------------------------------------------------------------
# 7. validation.py: is_head(get_full_flags(ea)) & import exemption
# ---------------------------------------------------------------------------

def test_validation_exempts_import_addresses_and_uses_full_flags():
    val_mod, _ = _load_ida_bound_module("validation.py", "val_iat")
    val_mod._cached_getseg = lambda ea: None
    assert val_mod.check_false_positive_patterns(
        0x140001000, 0x14000D1C0, "IoReportDetectedDevice", import_addresses={0x14000D1C0}
    ) == 0

    seen_flags = []
    val_mod.ida_segment.SEGPERM_EXEC = 1
    val_mod._cached_getseg = lambda ea: types.SimpleNamespace(perm=1, type=2)
    val_mod.ida_bytes.get_full_flags = lambda ea: 0x10400
    val_mod.ida_bytes.is_head = lambda fl: (seen_flags.append(fl), True)[1]
    val_mod.ida_ua.insn_t = lambda: types.SimpleNamespace()
    val_mod.ida_ua.decode_insn = lambda insn, ea: True
    val_mod.ida_idp.is_call_insn = lambda insn: True
    val_mod.ida_idp.is_indirect_jump_insn = lambda insn: False

    ok, _reason = val_mod.validate_instruction_context(0x140019165, 0x14000D1C0, "Call Near")
    assert ok is True
    assert seen_flags == [0x10400]


# ---------------------------------------------------------------------------
# 8. AsmGenerator.generate_asm_files merges asm_files across categories
# ---------------------------------------------------------------------------

def test_asm_generate_merges_overloaded_names_across_categories(tmp_path):
    gen = AsmGenerator(output_dir=tmp_path, module_name="mod")
    all_funcs = [
        {
            "function_id": 670,
            "function_name": "operator new",
            "mangled_name": "??2@YAPEAX_K@Z",
            "function_address": 0x18001E11C,
            "assembly_code": "sub rsp, 28h\nret",
            "function_signature": "",
            "function_signature_extended": "",
            "simple_inbound_xrefs": "[]",
            "simple_outbound_xrefs": "[]",
            "string_literals": "[]",
            "dangerous_api_calls": "[]",
        },
        {
            "function_id": 571,
            "function_name": "operator new",
            "mangled_name": "??2@YAPEAX_KAEBUnothrow_t@std@@@Z",
            "function_address": 0x18001D1DC,
            "assembly_code": "sub rsp, 28h\nret",
            "function_signature": "",
            "function_signature_extended": "",
            "simple_inbound_xrefs": "[]",
            "simple_outbound_xrefs": "[]",
            "string_literals": "[]",
            "dangerous_api_calls": "[]",
        },
    ]
    _count, idx = gen.generate_asm_files(all_funcs)
    assert "operator new" in idx
    # Must contain BOTH standalone and library .asm files
    assert len(idx["operator new"]["asm_files"]) == 2


# ---------------------------------------------------------------------------
# 9. stack_analysis.discover_gs_prolog_helpers kills clobbered regs via ida_idp.CF_CHG1
# ---------------------------------------------------------------------------

def test_discover_gs_prolog_helpers_rejects_non_gs_seh_prolog4():
    stack_mod, compat_mod = _load_ida_bound_module("stack_analysis.py", "stack_cf_chg1")
    stack_mod._GS_PROLOG_HELPER_CACHE.clear()

    # Configure mock ISA opcodes & CF_CHG1 on ida_idp (NOT ida_ua!)
    stack_mod.ida_idp.CF_CHG1 = 0x00004
    stack_mod.ida_idp.is_call_insn = lambda insn: False
    stack_mod.ida_allins.NN_mov = 1
    stack_mod.ida_allins.NN_xor = 2
    stack_mod.ida_allins.NN_cmp = 3
    stack_mod.ida_allins.NN_jmp = 4
    stack_mod.ida_ua.o_reg = 1
    stack_mod.ida_ua.o_mem = 2
    stack_mod.ida_ua.o_displ = 3
    stack_mod.ida_ua.o_near = 4
    stack_mod.ida_ua.o_far = 5

    cookie_va = 0x10010040
    # Non-GS __SEH_prolog4: mov eax, [cookie]; xor eax, ebp; mov eax, [ebp-4]; mov [ebp-8], eax
    non_gs_insns = {
        0x1000: (1, (1, 0, 0), (2, 0, cookie_va), 0x00004),  # mov eax, [cookie]
        0x1005: (2, (1, 0, 0), (1, 5, 0), 0x00004),          # xor eax, ebp
        0x1007: (1, (1, 0, 0), (3, 5, 0), 0x00004),          # mov eax, [ebp-4] (clobbers eax!)
        0x100A: (1, (3, 5, 0), (1, 0, 0), 0x00004),          # mov [ebp-8], eax
    }
    # Real GS __SEH_prolog4_GS: mov eax, [cookie]; xor eax, ebp; mov [ebp-1Ch], eax
    real_gs_insns = {
        0x2000: (1, (1, 0, 0), (2, 0, cookie_va), 0x00004),  # mov eax, [cookie]
        0x2005: (2, (1, 0, 0), (1, 5, 0), 0x00004),          # xor eax, ebp
        0x2007: (1, (3, 5, 0), (1, 0, 0), 0x00004),          # mov [ebp-1Ch], eax (cookie stored!)
    }
    all_insns = {**non_gs_insns, **real_gs_insns}

    class FakeInsn:
        def __init__(self):
            self.itype = 0
            self.Op1 = types.SimpleNamespace(type=0, reg=0, addr=0)
            self.Op2 = types.SimpleNamespace(type=0, reg=0, addr=0)
            self._cf = 0
        def get_canon_feature(self):
            return self._cf

    def fake_decode(insn, ea):
        if ea not in all_insns:
            return False
        itype, op1, op2, cf = all_insns[ea]
        insn.itype = itype
        insn.Op1 = types.SimpleNamespace(type=op1[0], reg=op1[1], addr=op1[2])
        insn.Op2 = types.SimpleNamespace(type=op2[0], reg=op2[1], addr=op2[2])
        insn._cf = cf
        return True

    class FakeXrefBlk:
        def __init__(self):
            self._refs = [0x1000, 0x2000]
            self._idx = 0
            self.frm = 0
        def first_to(self, ea, flags):
            self.frm = self._refs[0]
            return True
        def next_to(self):
            self._idx += 1
            if self._idx < len(self._refs):
                self.frm = self._refs[self._idx]
                return True
            return False

    stack_mod.ida_ua.insn_t = FakeInsn
    stack_mod.ida_ua.decode_insn = fake_decode
    stack_mod.ida_xref.xrefblk_t = FakeXrefBlk
    stack_mod.ida_xref.XREF_DATA = 1
    compat_mod.get_func_start = lambda ea: 0x1000 if ea < 0x2000 else 0x2000
    compat_mod.get_func_info = lambda ea: compat_mod.FuncInfo(start_ea=ea, end_ea=ea + 0x40, flags=0)
    compat_mod.iter_func_items = lambda fea: sorted(non_gs_insns if fea == 0x1000 else real_gs_insns)

    helpers = stack_mod.discover_gs_prolog_helpers(cookie_va, checker_eas=set())
    assert helpers == {0x2000}

