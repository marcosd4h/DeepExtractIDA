"""Behavioral contract unit tests for deep_extract/ida_compat.py across IDA 9.2 and 9.5 mocks.

Uses test-scoped ``unittest.mock.patch.dict(sys.modules, ...)`` so tests/conftest.py
remains 100% IDA-free.
"""

import importlib.util
import pathlib
import sys
import types
import warnings
from unittest import mock

import pytest


IDA_COMPAT_PATH = pathlib.Path(__file__).resolve().parent.parent / "deep_extract" / "ida_compat.py"
BADADDR = 0xFFFFFFFFFFFFFFFF


def _load_compat_with_mocks(mods: dict):
    mod_name = "deep_extract._test_ida_compat"
    with mock.patch.dict(sys.modules, mods):
        sys.modules.pop(mod_name, None)
        spec = importlib.util.spec_from_file_location(mod_name, str(IDA_COMPAT_PATH))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod


def _make_base_ida_mocks():
    ida_idaapi = types.SimpleNamespace(BADADDR=BADADDR)
    ida_pro = types.SimpleNamespace(IDA_SDK_VERSION=950)
    ida_idp = types.SimpleNamespace(PLFM_386=0, ph_get_id=lambda: 0)
    ida_bytes = types.SimpleNamespace()
    ida_nalt = types.SimpleNamespace(get_switch_info=lambda ea: None)
    ida_range = types.SimpleNamespace(rangeset_t=lambda: [])
    ida_xref = types.SimpleNamespace(calc_switch_cases=lambda ea, si: None)
    ida_strlist = types.SimpleNamespace(get_strlist_qty=lambda: 0)
    idautils = types.SimpleNamespace(Functions=lambda: [], FuncItems=lambda ea: [])
    ida_gdl = types.SimpleNamespace(is_ret_block=lambda t: t == 2, is_noret_block=lambda t: t == 5)
    ida_hexrays = types.SimpleNamespace(
        MERR_OK=0,
        MERR_CANCELED=-18,
        init_hexrays_plugin=lambda: True,
        decompile=lambda ea, hf=None, flags=0: ("cfunc_92", ea),
        mba_ranges_t=lambda pfn: ("mba_ranges", pfn),
        EXFL_VFTABLE=0x100,
    )
    ida_regfinder = types.SimpleNamespace(
        find_reg_value_info=lambda rvi, ea, reg, md=0: True,
    )
    return {
        "ida_idaapi": ida_idaapi,
        "ida_pro": ida_pro,
        "ida_idp": ida_idp,
        "ida_bytes": ida_bytes,
        "ida_nalt": ida_nalt,
        "ida_range": ida_range,
        "ida_xref": ida_xref,
        "ida_strlist": ida_strlist,
        "idautils": idautils,
        "ida_gdl": ida_gdl,
        "ida_hexrays": ida_hexrays,
        "ida_regfinder": ida_regfinder,
    }


def test_ida_95_primary_paths_and_contracts():
    mods = _make_base_ida_mocks()

    class _FEI:
        start_ea = 0x1000
        end_ea = 0x1040
        def get_flags(self): return 0x14
        def get_frsize(self): return 0x20
        def get_frregs(self): return 8
        def get_argsize(self): return 0
        def get_fpd(self): return 0
        def is_lib(self): return True
        def is_thunk(self): return False
        def is_unwind(self): return True
        def is_catch(self): return False
        def has_fuzzy_sp(self): return False
        def uses_frame(self): return True
        def does_return(self): return True
        def is_purged_ok(self): return True
        def analyzed_sp(self): return True
        def is_outlined(self): return False
        def is_oversized(self): return True

    class _ItemIter:
        def __init__(self):
            self._items = [0x1000, 0x1004, 0x100A]
            self._idx = 0
        def set(self, ea): return ea == 0x1000
        def current(self): return self._items[self._idx]
        def next_head(self):
            self._idx += 1
            return self._idx < len(self._items)

    mods["ida_funcs"] = types.SimpleNamespace(
        func_entry_info_t=_FEI,
        get_func_entry_info=lambda fi, ea: ea == 0x1000,
        get_func_start=lambda ea: 0x1000 if 0x1000 <= ea < 0x1040 else BADADDR,
        get_func_qty=lambda: 2,
        get_func_ea_by_num=lambda i: [0x1000, 0x2000][i],
        function_item_iterator_t=_ItemIter,
        calc_func_size_ea=lambda ea: 0x55,
        get_func_ranges_ea=lambda rs, ea: rs.append((0x1000, 0x1040)),
        reanalyze_function_ea=lambda ea: None,
        calc_thunk_function_target=lambda fi: (0x5000, 0x6000),
    )

    seen_gsi_flags = []

    class _SegI:
        start_ea = 0x1000
        end_ea = 0x2000
        def get_perm(self): return 5
        def get_type(self): return 2
        def get_name(self): return ".text"
        def get_sclass(self): return "CODE"
        def is_64bit(self): return True
        def is_32bit(self): return False

    def _get_seg_info(si, ea, flags=0):
        seen_gsi_flags.append(flags)
        return True

    mods["ida_segment"] = types.SimpleNamespace(
        GSI_NAME=1,
        GSI_SCLASS=2,
        segment_info_t=_SegI,
        get_segment_info=_get_seg_info,
        get_segment_name=lambda ea: ".text",
        get_segment_class=lambda ea: "CODE",
    )
    mods["ida_frame"] = types.SimpleNamespace(
        get_func_frame_ea=lambda tif, ea: True,
        get_frame_part_ea=lambda rng, ea, part: True,
        frame_off_retaddr_ea=lambda ea: 0x28,
        build_stkvar_xrefs_ea=lambda out, ea, s, e: None,
        calc_stkvar_struc_offset_ea=lambda ea, insn, opnum: 0x10,
    )
    mods["ida_xref"].has_external_refs_ea = lambda fea, ea: True

    class _StrEx:
        ea = 0x3000
        length = 5
        type = 0
        synthetic_string = "hello"

    mods["ida_strlist"] = types.SimpleNamespace(
        get_strlist_qty=lambda: 1,
        string_info_ex_t=_StrEx,
        get_strlist_item_ex=lambda si, i: True,
    )
    mods["ida_hexrays"].decompile_function = lambda ea, hf=None, flags=0: ("cfunc_95", ea, flags)
    mods["ida_hexrays"].set_decompiler_timeout = lambda ms: 0
    mods["ida_hexrays"].is_decompiler_usable = lambda: True
    mods["ida_hexrays"].decomp_ranges_t = lambda ea: ("decomp_ranges", ea)

    class _QFC:
        def __init__(self, title, ea, ea1, ea2, flags): pass
        def size(self): return 2
        def __getitem__(self, i): return types.SimpleNamespace(start_ea=0x1000 + i * 0x10, end_ea=0x1010 + i * 0x10)
        def calc_block_type(self, i): return 2 if i == 1 else 0
        def is_ret_block(self, i): return i == 1
        def is_noret_block(self, i): return False
        def nsucc(self, i): return 1 if i == 0 else 0
        def succ(self, i, j): return 1
        def npred(self, i): return 1 if i == 1 else 0
        def pred(self, i, j): return 0

    mods["ida_gdl"].qflow_chart_ea_t = _QFC

    compat = _load_compat_with_mocks(mods)
    with warnings.catch_warnings():
        warnings.simplefilter("error", DeprecationWarning)
        assert compat.is_x86_family() is True
        fi = compat.get_func_info(0x1000)
        assert fi is not None and fi.is_lib and fi.is_oversized and fi.is_unwind and fi.frsize == 0x20
        assert list(compat.iter_functions()) == [0x1000, 0x2000]
        assert list(compat.iter_func_items(0x1000)) == [0x1000, 0x1004, 0x100A]
        assert compat.resolve_thunk_once(0x1000) == (0x5000, 0x6000)
        assert compat.calc_func_size(0x1000) == 0x55
        assert compat.get_func_ranges(0x1000) == [(0x1000, 0x1040)]

        si = compat.get_segment_info(0x1000)
        assert si is not None and si.name == ".text" and si.sclass == "CODE"
        assert seen_gsi_flags == [3], "Must pass GSI_NAME | GSI_SCLASS"

        fc = compat.make_flowchart(0x1000)
        assert fc is not None and fc.size == 2
        assert fc.is_ret_block(1) is True and fc.is_ret_block(0) is False
        assert [b.id for b in fc[0].succs()] == [1]

        sitems = list(compat.iter_strlist_items())
        assert len(sitems) == 1 and sitems[0].synthetic_text == "hello"
        assert compat.set_decompiler_timeout_ms(5000) == 0
        assert compat.decompile_func_ea(0x1000, None, 7) == ("cfunc_95", 0x1000, 7)
        assert compat.rvi_get_num(types.SimpleNamespace(get_num=lambda: None)) is None
        assert compat.rvi_get_num(types.SimpleNamespace(get_num=lambda: 0x140001000)) == 0x140001000


def test_ida_92_fallback_paths_and_contracts():
    mods = _make_base_ida_mocks()
    mods["ida_pro"].IDA_SDK_VERSION = 920
    mods["ida_idp"].ph_get_id = lambda: 13  # ARM (non-x86)

    pfn = types.SimpleNamespace(
        start_ea=0x1000, end_ea=0x1030, flags=0x14, frsize=0x18, frregs=4, argsize=0, fpd=0
    )
    mods["ida_funcs"] = types.SimpleNamespace(
        FUNC_LIB=0x04, FUNC_THUNK=0x80, FUNC_FRAME=0x10, FUNC_NORET=0x01,
        get_func=lambda ea: pfn if ea == 0x1000 else None,
        calc_func_size=lambda f: 0x30,
        get_func_ranges=lambda rs, f: rs.append((f.start_ea, f.end_ea)),
        reanalyze_function=lambda f: None,
        calc_thunk_func_target=lambda f: (0x7000, BADADDR),
    )
    mods["idautils"].Functions = lambda: [0x1000]
    mods["idautils"].FuncItems = lambda ea: [0x1000, 0x1004]

    seg_obj = types.SimpleNamespace(start_ea=0x1000, end_ea=0x2000, perm=5, type=2)
    mods["ida_segment"] = types.SimpleNamespace(
        getseg=lambda ea: seg_obj,
        get_segm_name=lambda s: ".text",
        get_segm_class=lambda s: "CODE",
    )
    mods["ida_frame"] = types.SimpleNamespace(
        get_func_frame=lambda tif, f: True,
        get_frame_part=lambda rng, f, part: None,  # void in 9.2!
        frame_off_retaddr=lambda f: 0x20,
        build_stkvar_xrefs=lambda out, f, s, e: None,
        calc_stkvar_struc_offset=lambda f, insn, op: 8,
    )
    mods["ida_xref"].has_external_refs = lambda f, ea: False

    class _BB:
        def __init__(self, idx, btype):
            self.id = idx
            self.start_ea = 0x1000 + idx * 0x10
            self.end_ea = self.start_ea + 0x10
            self.type = btype
        def succs(self): return []
        def preds(self): return []

    class _LegacyFC:
        def __init__(self, f, flags=0):
            self._b = [_BB(0, 0), _BB(1, 2)]
            self.size = len(self._b)
        def __getitem__(self, i): return self._b[i]

    mods["ida_gdl"].FlowChart = _LegacyFC

    class _Str92:
        ea = 0x4000
        length = 4
        type = 0

    mods["ida_strlist"] = types.SimpleNamespace(
        get_strlist_qty=lambda: 1,
        string_info_t=_Str92,
        get_strlist_item=lambda si, i: True,
    )

    compat = _load_compat_with_mocks(mods)
    assert compat.is_x86_family() is False
    fi = compat.get_func_info(0x1000)
    assert fi is not None and fi.is_lib is True and fi.uses_frame is True and fi.is_oversized is False
    assert compat.resolve_thunk_once(0x1000) == (0x7000, BADADDR)
    assert compat.get_frame_part(None, 0x1000, 0) is True  # void normalized to True
    assert compat.set_decompiler_timeout_ms(5000) is None
    assert compat.decompile_func_ea(0x1000, None, 0) == ("cfunc_92", 0x1000)
    fc = compat.make_flowchart(0x1000)
    assert fc is not None and fc.is_ret_block(1) is True and fc.is_ret_block(0) is False
    expr_92 = types.SimpleNamespace(m=0x18, exflags=0x100)
    assert compat.cexpr_memref_byteoff(expr_92) == 0x18
    assert compat.cexpr_is_vftable(expr_92) is True


def test_plan_and_wait_defaults_end_to_badaddr():
    seen = {}
    mods = _make_base_ida_mocks()
    mods["ida_frame"] = types.SimpleNamespace()
    mods["ida_funcs"] = types.SimpleNamespace()
    mods["ida_segment"] = types.SimpleNamespace()
    mods["ida_auto"] = types.SimpleNamespace(
        plan_and_wait=lambda ea1, ea2, final_pass=True: seen.update(ea1=ea1, ea2=ea2, final_pass=final_pass) or 1
    )
    compat = _load_compat_with_mocks(mods)
    with mock.patch.dict(sys.modules, {"ida_auto": mods["ida_auto"]}):
        assert compat.plan_and_wait(0x101161F0) == 1
    assert seen["ea1"] == 0x101161F0
    assert seen["ea2"] == BADADDR
    assert seen["final_pass"] is True
