"""
IDA Pro 9.1 - 9.5 SDK compatibility layer.

Centralizes all version-specific IDA Python API calls behind pure
``hasattr`` / ``getattr`` feature detection so DeepExtract uses the latest
non-deprecated IDA 9.5 APIs (``*_ea``, ``func_entry_info_t``,
``segment_info_t``, ``function_item_iterator_t``, ``qflow_chart_ea_t``,
``set_decompiler_timeout``, ``get_strlist_item_ex``) while maintaining
backward compatibility with IDA 9.1 - 9.3.

No other module in ``deep_extract`` should call IDA 9.5-deprecated functions
directly; this invariant is enforced by ``tests/test_no_deprecated_ida_calls.py``.
"""

from dataclasses import dataclass
from typing import Any, Iterator, List, Optional, Tuple

import ida_bytes
import ida_frame
import ida_funcs
import ida_idaapi
import ida_idp
import ida_nalt
import ida_pro
import ida_range
import ida_segment
import ida_strlist
import ida_xref
import idautils

try:
    import ida_gdl
except ImportError:
    ida_gdl = None  # type: ignore[assignment]

try:
    import ida_hexrays
except ImportError:
    ida_hexrays = None  # type: ignore[assignment]

try:
    import ida_regfinder
except ImportError:
    ida_regfinder = None  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# SDK / Processor helpers
# ---------------------------------------------------------------------------

def get_sdk_version() -> int:
    """Return IDA_SDK_VERSION as an integer (e.g. 920, 950)."""
    return int(getattr(ida_pro, "IDA_SDK_VERSION", 900))


def is_x86_family() -> bool:
    """Return True iff the active IDA processor module is x86/x64 (PLFM_386)."""
    try:
        return ida_idp.ph_get_id() == ida_idp.PLFM_386
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Function metadata & iteration
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class FuncInfo:
    """Normalized function entry metadata (uniform across func_entry_info_t and func_t)."""
    start_ea: int
    end_ea: int
    flags: int
    frsize: int = 0
    frregs: int = 0
    argsize: int = 0
    fpd: int = 0
    is_lib: bool = False
    is_thunk: bool = False
    is_unwind: bool = False
    is_catch: bool = False
    has_fuzzy_sp: bool = False
    uses_frame: bool = False
    does_return: bool = True
    is_purged_ok: bool = False
    analyzed_sp: bool = False
    is_outlined: bool = False
    is_oversized: bool = False

    @property
    def size(self) -> int:
        return max(0, self.end_ea - self.start_ea)


def get_func_start(ea: int) -> int:
    """Return start_ea of the function containing *ea*, or BADADDR."""
    if ea is None or ea == ida_idaapi.BADADDR:
        return ida_idaapi.BADADDR
    if hasattr(ida_funcs, "get_func_start"):
        return ida_funcs.get_func_start(ea)
    pfn = ida_funcs.get_func(ea)
    return pfn.start_ea if pfn else ida_idaapi.BADADDR


def get_func_info(ea: int) -> Optional[FuncInfo]:
    """Return normalized FuncInfo for the function containing *ea*, or None."""
    if ea is None or ea == ida_idaapi.BADADDR:
        return None
    if hasattr(ida_funcs, "get_func_entry_info") and hasattr(ida_funcs, "func_entry_info_t"):
        fi = ida_funcs.func_entry_info_t()
        if not ida_funcs.get_func_entry_info(fi, ea):
            return None
        flags = int(fi.get_flags())
        return FuncInfo(
            start_ea=int(fi.start_ea),
            end_ea=int(fi.end_ea),
            flags=flags,
            frsize=int(fi.get_frsize()),
            frregs=int(fi.get_frregs()),
            argsize=int(fi.get_argsize()),
            fpd=int(fi.get_fpd()),
            is_lib=bool(fi.is_lib()),
            is_thunk=bool(fi.is_thunk()),
            is_unwind=bool(fi.is_unwind()),
            is_catch=bool(fi.is_catch()),
            has_fuzzy_sp=bool(fi.has_fuzzy_sp()),
            uses_frame=bool(fi.uses_frame()),
            does_return=bool(fi.does_return()),
            is_purged_ok=bool(fi.is_purged_ok()),
            analyzed_sp=bool(fi.analyzed_sp()),
            is_outlined=bool(fi.is_outlined()),
            is_oversized=bool(fi.is_oversized()) if hasattr(fi, "is_oversized") else False,
        )

    pfn = ida_funcs.get_func(ea)
    if not pfn:
        return None
    flags = int(getattr(pfn, "flags", 0) or 0)
    return FuncInfo(
        start_ea=int(pfn.start_ea),
        end_ea=int(pfn.end_ea),
        flags=flags,
        frsize=int(getattr(pfn, "frsize", 0) or 0),
        frregs=int(getattr(pfn, "frregs", 0) or 0),
        argsize=int(getattr(pfn, "argsize", 0) or 0),
        fpd=int(getattr(pfn, "fpd", 0) or 0),
        is_lib=bool(flags & getattr(ida_funcs, "FUNC_LIB", 0x04)),
        is_thunk=bool(flags & getattr(ida_funcs, "FUNC_THUNK", 0x80)),
        is_unwind=bool(flags & getattr(ida_funcs, "FUNC_UNWIND", 0)),
        is_catch=bool(flags & getattr(ida_funcs, "FUNC_CATCH", 0)),
        has_fuzzy_sp=bool(flags & getattr(ida_funcs, "FUNC_FUZZY_SP", 0)),
        uses_frame=bool(flags & getattr(ida_funcs, "FUNC_FRAME", 0x10)),
        does_return=not bool(flags & getattr(ida_funcs, "FUNC_NORET", 0x01)),
        is_purged_ok=bool(flags & getattr(ida_funcs, "FUNC_PURGED_OK", 0)),
        analyzed_sp=bool(flags & getattr(ida_funcs, "FUNC_SP_READY", 0)),
        is_outlined=bool(flags & getattr(ida_funcs, "FUNC_OUTLINE", 0)),
        is_oversized=bool(pfn.is_oversized()) if hasattr(pfn, "is_oversized") else False,
    )


def iter_functions() -> Iterator[int]:
    """Yield start_ea for every function in the database without deprecated APIs."""
    if hasattr(ida_funcs, "get_func_qty") and hasattr(ida_funcs, "get_func_ea_by_num"):
        qty = ida_funcs.get_func_qty()
        for i in range(qty):
            ea = ida_funcs.get_func_ea_by_num(i)
            if ea != ida_idaapi.BADADDR:
                yield int(ea)
        return
    for ea in idautils.Functions():
        yield int(ea)


def iter_func_items(ea: int) -> Iterator[int]:
    """Yield head addresses across all chunks of the function containing *ea*."""
    if ea is None or ea == ida_idaapi.BADADDR:
        return
    if hasattr(ida_funcs, "function_item_iterator_t"):
        it = ida_funcs.function_item_iterator_t()
        if not it.set(ea):
            return
        while True:
            yield int(it.current())
            if not it.next_head():
                break
        return
    for item_ea in idautils.FuncItems(ea):
        yield int(item_ea)


def calc_func_size(ea: int) -> int:
    """Return total byte size across all chunks of the function at *ea*."""
    if ea is None or ea == ida_idaapi.BADADDR:
        return 0
    if hasattr(ida_funcs, "calc_func_size_ea"):
        return int(ida_funcs.calc_func_size_ea(ea))
    pfn = ida_funcs.get_func(ea)
    if not pfn:
        return 0
    return int(ida_funcs.calc_func_size(pfn))


def get_func_ranges(ea: int) -> "ida_range.rangeset_t":
    """Return an ``ida_range.rangeset_t`` containing all chunks of the function at *ea*."""
    rs = ida_range.rangeset_t()
    if ea is None or ea == ida_idaapi.BADADDR:
        return rs
    if hasattr(ida_funcs, "get_func_ranges_ea"):
        ida_funcs.get_func_ranges_ea(rs, ea)
        return rs
    pfn = ida_funcs.get_func(ea)
    if pfn:
        ida_funcs.get_func_ranges(rs, pfn)
    return rs


def reanalyze_function(ea: int) -> None:
    """Request reanalysis of the function at *ea*."""
    if ea is None or ea == ida_idaapi.BADADDR:
        return
    if hasattr(ida_funcs, "reanalyze_function_ea"):
        ida_funcs.reanalyze_function_ea(ea)
        return
    pfn = ida_funcs.get_func(ea)
    if pfn:
        ida_funcs.reanalyze_function(pfn)


def plan_and_wait(ea1: int, ea2: Optional[int] = None) -> int:
    """Analyze ``[ea1, ea2]`` and wait.

    IDA 9.5 requires both bounds. The historical one-argument form analyzed
    from ``ea1`` through the end of the program, which is ``ea2 == BADADDR``.
    """
    import ida_auto
    if ea2 is None:
        ea2 = ida_idaapi.BADADDR
    return int(ida_auto.plan_and_wait(ea1, ea2))


def resolve_thunk_once(ea: int) -> Tuple[int, int]:
    """Resolve one thunk step via IDA kernel API.

    Returns ``(target_ea, ptr_ea)``, where ``ptr_ea`` is non-BADADDR when
    the thunk jumps through an indirect function pointer (e.g. IAT slot).
    """
    if ea is None or ea == ida_idaapi.BADADDR:
        return ida_idaapi.BADADDR, ida_idaapi.BADADDR

    res: Any = ida_idaapi.BADADDR
    if (
        hasattr(ida_funcs, "calc_thunk_function_target")
        and hasattr(ida_funcs, "get_func_entry_info")
        and hasattr(ida_funcs, "func_entry_info_t")
    ):
        fi = ida_funcs.func_entry_info_t()
        if not ida_funcs.get_func_entry_info(fi, ea):
            return ida_idaapi.BADADDR, ida_idaapi.BADADDR
        res = ida_funcs.calc_thunk_function_target(fi)
    elif hasattr(ida_funcs, "calc_thunk_func_target"):
        pfn = ida_funcs.get_func(ea)
        if not pfn:
            return ida_idaapi.BADADDR, ida_idaapi.BADADDR
        res = ida_funcs.calc_thunk_func_target(pfn)

    if isinstance(res, tuple):
        target = int(res[0]) if len(res) > 0 and res[0] is not None else ida_idaapi.BADADDR
        ptr = int(res[1]) if len(res) > 1 and res[1] is not None else ida_idaapi.BADADDR
        return target, ptr
    return (int(res) if res is not None else ida_idaapi.BADADDR), ida_idaapi.BADADDR


# ---------------------------------------------------------------------------
# Segment metadata
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SegInfo:
    """Normalized segment metadata (uniform across segment_info_t and segment_t)."""
    start_ea: int
    end_ea: int
    perm: int
    type: int
    name: str
    sclass: str
    is_64bit: bool = False
    is_32bit: bool = False


def get_segment_info(ea: int) -> Optional[SegInfo]:
    """Return normalized SegInfo for the segment containing *ea*, or None."""
    if ea is None or ea == ida_idaapi.BADADDR:
        return None
    if hasattr(ida_segment, "get_segment_info") and hasattr(ida_segment, "segment_info_t"):
        si = ida_segment.segment_info_t()
        gsi_flags = (
            getattr(ida_segment, "GSI_NAME", 0)
            | getattr(ida_segment, "GSI_SCLASS", 0)
        )
        if not ida_segment.get_segment_info(si, ea, gsi_flags):
            return None
        return SegInfo(
            start_ea=int(si.start_ea),
            end_ea=int(si.end_ea),
            perm=int(si.get_perm()),
            type=int(si.get_type()),
            name=si.get_name() or "",
            sclass=si.get_sclass() or "",
            is_64bit=bool(si.is_64bit()) if hasattr(si, "is_64bit") else False,
            is_32bit=bool(si.is_32bit()) if hasattr(si, "is_32bit") else False,
        )

    seg = ida_segment.getseg(ea)
    if not seg:
        return None
    return SegInfo(
        start_ea=int(seg.start_ea),
        end_ea=int(seg.end_ea),
        perm=int(getattr(seg, "perm", 0) or 0),
        type=int(getattr(seg, "type", 0) or 0),
        name=ida_segment.get_segm_name(seg) or "",
        sclass=ida_segment.get_segm_class(seg) or "",
        is_64bit=bool(seg.is_64bit()) if hasattr(seg, "is_64bit") else False,
        is_32bit=bool(seg.is_32bit()) if hasattr(seg, "is_32bit") else False,
    )


def iter_segments() -> Iterator[SegInfo]:
    """Yield normalized SegInfo for every segment in the database."""
    for seg_ea in idautils.Segments():
        si = get_segment_info(int(seg_ea))
        if si is not None:
            yield si


def get_segment_name(ea: int) -> str:
    """Return segment name at *ea*, or empty string."""
    if ea is None or ea == ida_idaapi.BADADDR:
        return ""
    if hasattr(ida_segment, "get_segment_name"):
        return ida_segment.get_segment_name(ea) or ""
    seg = ida_segment.getseg(ea)
    return (ida_segment.get_segm_name(seg) or "") if seg else ""


def get_segment_class(ea: int) -> str:
    """Return segment class at *ea*, or empty string."""
    if ea is None or ea == ida_idaapi.BADADDR:
        return ""
    if hasattr(ida_segment, "get_segment_class"):
        return ida_segment.get_segment_class(ea) or ""
    seg = ida_segment.getseg(ea)
    return (ida_segment.get_segm_class(seg) or "") if seg else ""


# ---------------------------------------------------------------------------
# Stack frame helpers
# ---------------------------------------------------------------------------

def get_func_frame(tif: Any, ea: int) -> bool:
    """Populate *tif* with the stack frame UDT of the function at *ea*."""
    if ea is None or ea == ida_idaapi.BADADDR:
        return False
    if hasattr(ida_frame, "get_func_frame_ea"):
        return bool(ida_frame.get_func_frame_ea(tif, ea))
    if hasattr(tif, "get_function_frame"):
        return bool(tif.get_function_frame(ea))
    pfn = ida_funcs.get_func(ea)
    if not pfn:
        return False
    return bool(ida_frame.get_func_frame(tif, pfn))


def get_frame_part(rng: "ida_range.range_t", ea: int, part: int) -> bool:
    """Populate *rng* with the frame section (*part*: FPC_*). Normalizes bool vs void."""
    if ea is None or ea == ida_idaapi.BADADDR:
        return False
    if hasattr(ida_frame, "get_frame_part_ea"):
        return bool(ida_frame.get_frame_part_ea(rng, ea, part))
    pfn = ida_funcs.get_func(ea)
    if not pfn:
        return False
    ida_frame.get_frame_part(rng, pfn, part)
    return True


def frame_off_retaddr(ea: int) -> int:
    """Return frame offset of return address for function at *ea*, or BADADDR."""
    if ea is None or ea == ida_idaapi.BADADDR:
        return ida_idaapi.BADADDR
    if hasattr(ida_frame, "frame_off_retaddr_ea"):
        return int(ida_frame.frame_off_retaddr_ea(ea))
    pfn = ida_funcs.get_func(ea)
    if not pfn:
        return ida_idaapi.BADADDR
    return int(ida_frame.frame_off_retaddr(pfn))


def build_stkvar_xrefs(out: Any, ea: int, start_off: int, end_off: int) -> None:
    """Populate *out* (xreflist_t) with xrefs to stack offsets [start_off, end_off)."""
    if ea is None or ea == ida_idaapi.BADADDR:
        return
    if hasattr(ida_frame, "build_stkvar_xrefs_ea"):
        ida_frame.build_stkvar_xrefs_ea(out, ea, start_off, end_off)
        return
    pfn = ida_funcs.get_func(ea)
    if pfn:
        ida_frame.build_stkvar_xrefs(out, pfn, start_off, end_off)


def calc_stkvar_struc_offset(ea: int, insn: Any, opnum: int) -> int:
    """Return stack-frame structure offset referenced by *insn* operand *opnum*, or BADADDR."""
    if ea is None or ea == ida_idaapi.BADADDR:
        return ida_idaapi.BADADDR
    if hasattr(ida_frame, "calc_stkvar_struc_offset_ea"):
        return int(ida_frame.calc_stkvar_struc_offset_ea(ea, insn, opnum))
    pfn = ida_funcs.get_func(ea)
    if not pfn:
        return ida_idaapi.BADADDR
    return int(ida_frame.calc_stkvar_struc_offset(pfn, insn, opnum))


# ---------------------------------------------------------------------------
# Xref & Switch helpers
# ---------------------------------------------------------------------------

def has_external_refs(func_ea: int, ea: int) -> bool:
    """Return True if *ea* has references from outside the function at *func_ea*."""
    if func_ea is None or func_ea == ida_idaapi.BADADDR:
        return False
    if hasattr(ida_xref, "has_external_refs_ea"):
        return bool(ida_xref.has_external_refs_ea(func_ea, ea))
    pfn = ida_funcs.get_func(func_ea)
    if not pfn:
        return False
    return bool(ida_xref.has_external_refs(pfn, ea))


def get_switch_info(ea: int) -> Optional[Any]:
    """Return ``switch_info_t`` at *ea*, or None."""
    if ea is None or ea == ida_idaapi.BADADDR:
        return None
    try:
        si = ida_nalt.get_switch_info(ea)
        if si is not None:
            return si
    except TypeError:
        si = ida_nalt.switch_info_t()
        res = ida_nalt.get_switch_info(si, ea)
        if res is not None and res is not False:
            return si if not isinstance(res, ida_nalt.switch_info_t) else res
    return None


def calc_switch_cases(ea: int, si: Any) -> Optional[Any]:
    """Return ``cases_and_targets_t`` for switch at *ea*, or None."""
    if si is None or ea is None or ea == ida_idaapi.BADADDR:
        return None
    return ida_xref.calc_switch_cases(ea, si)


# ---------------------------------------------------------------------------
# FlowChart adapter (avoids deprecated get_func on IDA 9.4+)
# ---------------------------------------------------------------------------

class BlockInfo:
    """Uniform basic block view across qflow_chart_ea_t and FlowChart."""

    __slots__ = ("id", "start_ea", "end_ea", "type", "is_ret", "is_noret", "_fc")

    def __init__(
        self,
        block_id: int,
        start_ea: int,
        end_ea: int,
        btype: int,
        is_ret: bool,
        is_noret: bool,
        fc: "FlowChartAdapter",
    ) -> None:
        self.id = block_id
        self.start_ea = start_ea
        self.end_ea = end_ea
        self.type = btype
        self.is_ret = is_ret
        self.is_noret = is_noret
        self._fc = fc

    def succs(self) -> Iterator["BlockInfo"]:
        return self._fc._block_succs(self.id)

    def preds(self) -> Iterator["BlockInfo"]:
        return self._fc._block_preds(self.id)


class FlowChartAdapter:
    """Uniform CFG wrapper backed by qflow_chart_ea_t (9.4+) or FlowChart (9.1-9.3)."""

    def __init__(self, backend: Any, is_ea_chart: bool) -> None:
        self._q = backend
        self._is_ea_chart = is_ea_chart
        self._size = int(backend.size()) if is_ea_chart else int(backend.size)
        self._blocks: List[BlockInfo] = []
        if is_ea_chart:
            for i in range(self._size):
                bb = backend[i]
                btype = int(backend.calc_block_type(i))
                is_ret = bool(backend.is_ret_block(i))
                is_noret = bool(backend.is_noret_block(i))
                self._blocks.append(
                    BlockInfo(i, int(bb.start_ea), int(bb.end_ea), btype, is_ret, is_noret, self)
                )
        else:
            for i in range(self._size):
                bb = backend[i]
                btype = int(bb.type)
                is_ret = bool(ida_gdl.is_ret_block(btype)) if ida_gdl else False
                is_noret = bool(ida_gdl.is_noret_block(btype)) if ida_gdl else False
                self._blocks.append(
                    BlockInfo(i, int(bb.start_ea), int(bb.end_ea), btype, is_ret, is_noret, self)
                )

    @property
    def size(self) -> int:
        return self._size

    def __len__(self) -> int:
        return self._size

    def __iter__(self) -> Iterator[BlockInfo]:
        return iter(self._blocks)

    def __getitem__(self, idx: int) -> BlockInfo:
        return self._blocks[idx]

    def is_ret_block(self, block_id: int) -> bool:
        return self._blocks[block_id].is_ret

    def is_noret_block(self, block_id: int) -> bool:
        return self._blocks[block_id].is_noret

    def _block_succs(self, block_id: int) -> Iterator[BlockInfo]:
        if self._is_ea_chart:
            n = self._q.nsucc(block_id)
            for j in range(n):
                sid = self._q.succ(block_id, j)
                if 0 <= sid < self._size:
                    yield self._blocks[sid]
        else:
            for succ_bb in self._q[block_id].succs():
                if 0 <= succ_bb.id < self._size:
                    yield self._blocks[succ_bb.id]

    def _block_preds(self, block_id: int) -> Iterator[BlockInfo]:
        if self._is_ea_chart:
            n = self._q.npred(block_id)
            for j in range(n):
                pid = self._q.pred(block_id, j)
                if 0 <= pid < self._size:
                    yield self._blocks[pid]
        else:
            for pred_bb in self._q[block_id].preds():
                if 0 <= pred_bb.id < self._size:
                    yield self._blocks[pred_bb.id]


def make_flowchart(ea: int, flags: int = 0) -> Optional[FlowChartAdapter]:
    """Build a FlowChartAdapter for the function at *ea*, or None if unavailable."""
    if ida_gdl is None or ea is None or ea == ida_idaapi.BADADDR:
        return None
    if hasattr(ida_gdl, "qflow_chart_ea_t"):
        fc = ida_gdl.qflow_chart_ea_t("", ea, ida_idaapi.BADADDR, ida_idaapi.BADADDR, flags)
        return FlowChartAdapter(fc, is_ea_chart=True)
    pfn = ida_funcs.get_func(ea)
    if not pfn:
        return None
    return FlowChartAdapter(ida_gdl.FlowChart(pfn, flags=flags), is_ea_chart=False)


# ---------------------------------------------------------------------------
# Regfinder helpers
# ---------------------------------------------------------------------------

def find_reg_value_info(rvi: Any, ea: int, reg: int, max_depth: int = 0) -> bool:
    """Populate *rvi* with register value information at *ea*."""
    if ida_regfinder is None or ea == ida_idaapi.BADADDR:
        return False
    if hasattr(ida_regfinder, "find_reg_value_info"):
        return bool(ida_regfinder.find_reg_value_info(rvi, ea, reg, max_depth))
    return False


def find_op_value_info(rvi: Any, insn: Any, op: Any, max_depth: int = 0) -> bool:
    """Populate *rvi* with operand value info (falls back to find_reg_value_info for o_reg)."""
    if ida_regfinder is None:
        return False
    if hasattr(ida_regfinder, "find_op_value_info"):
        return bool(ida_regfinder.find_op_value_info(rvi, insn, op, max_depth))
    import ida_ua
    if op.type == ida_ua.o_reg and hasattr(ida_regfinder, "find_reg_value_info"):
        return bool(ida_regfinder.find_reg_value_info(rvi, insn.ea, op.reg, max_depth))
    return False


def rvi_get_num(rvi: Any) -> Optional[int]:
    """Extract numeric value from ``reg_value_info_t``, normalizing None/int return."""
    if rvi is None:
        return None
    val = rvi.get_num()
    if val is None or isinstance(val, bool):
        return None
    return int(val)


# ---------------------------------------------------------------------------
# String list helpers
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class StrListItem:
    """Normalized entry from IDA's string list."""
    ea: int
    length: int
    strtype: int
    synthetic_text: str = ""


def iter_strlist_items() -> Iterator[StrListItem]:
    """Yield normalized entries from ``ida_strlist`` across IDA 9.1 - 9.5."""
    qty = ida_strlist.get_strlist_qty()
    if hasattr(ida_strlist, "get_strlist_item_ex") and hasattr(ida_strlist, "string_info_ex_t"):
        si_ex = ida_strlist.string_info_ex_t()
        for i in range(qty):
            if ida_strlist.get_strlist_item_ex(si_ex, i):
                synth = getattr(si_ex, "synthetic_string", "") or ""
                yield StrListItem(
                    ea=int(si_ex.ea),
                    length=int(si_ex.length),
                    strtype=int(si_ex.type),
                    synthetic_text=str(synth),
                )
        return

    si = ida_strlist.string_info_t()
    for i in range(qty):
        if ida_strlist.get_strlist_item(si, i):
            # Defensive best-effort support for IDA 9.4's string_info_t.decompiler_string
            decomp_str = getattr(si, "decompiler_string", "") or ""
            yield StrListItem(
                ea=int(si.ea),
                length=int(si.length),
                strtype=int(si.type),
                synthetic_text=str(decomp_str),
            )


# ---------------------------------------------------------------------------
# Hex-Rays Decompiler helpers
# ---------------------------------------------------------------------------

def is_decompiler_usable() -> bool:
    """Return True if Hex-Rays is loaded and usable for the active database."""
    if ida_hexrays is None:
        return False
    if hasattr(ida_hexrays, "is_decompiler_usable"):
        try:
            if not ida_hexrays.init_hexrays_plugin():
                return False
            return bool(ida_hexrays.is_decompiler_usable())
        except Exception:
            return False
    try:
        return bool(ida_hexrays.init_hexrays_plugin())
    except Exception:
        return False


def set_decompiler_timeout_ms(msecs: int) -> Optional[int]:
    """Set native Hex-Rays timeout (IDA 9.5+). Returns previous timeout or None if unsupported."""
    if ida_hexrays is None or not hasattr(ida_hexrays, "set_decompiler_timeout"):
        return None
    return int(ida_hexrays.set_decompiler_timeout(int(msecs)))


def decompile_func_ea(ea: int, hf: Any = None, flags: int = 0) -> Any:
    """Decompile the function at *ea* using ``decompile_function`` (9.4+) or ``decompile`` (9.1-9.3)."""
    if ida_hexrays is None or ea is None or ea == ida_idaapi.BADADDR:
        return None
    if hasattr(ida_hexrays, "decompile_function"):
        return ida_hexrays.decompile_function(ea, hf, flags)
    return ida_hexrays.decompile(ea, hf, flags)


def make_decomp_ranges(ea: int) -> Any:
    """Construct ``decomp_ranges_t(ea)`` (9.4+) or ``mba_ranges_t(pfn)`` (9.1-9.3)."""
    if ida_hexrays is None or ea is None or ea == ida_idaapi.BADADDR:
        return None
    if hasattr(ida_hexrays, "decomp_ranges_t"):
        return ida_hexrays.decomp_ranges_t(ea)
    pfn = ida_funcs.get_func(ea)
    if not pfn:
        return None
    return ida_hexrays.mba_ranges_t(pfn)


def cexpr_memref_byteoff(expr: Any) -> int:
    """Return byte offset for a ``cot_memptr`` / ``cot_memref`` expression."""
    if hasattr(expr, "memref_byteoff"):
        return int(expr.memref_byteoff())
    return int(getattr(expr, "m", 0))


def cexpr_is_vftable(expr: Any) -> bool:
    """Return True if *expr* accesses a vftable pointer."""
    if hasattr(expr, "is_vftable"):
        return bool(expr.is_vftable())
    exflags = int(getattr(expr, "exflags", 0))
    exfl_vftable = int(getattr(ida_hexrays, "EXFL_VFTABLE", 0x100)) if ida_hexrays else 0x100
    return bool(exflags & exfl_vftable)
