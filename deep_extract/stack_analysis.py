"""
Stack frame, exception handler, prototype, and structural GS canary analysis.
"""

import time
from typing import Any, Dict, List, Optional, Set, Tuple

import ida_bytes
import ida_frame
import ida_funcs
import ida_idaapi
import ida_idp
import ida_nalt
import ida_range
import ida_tryblks
import ida_typeinf
import ida_ua
import ida_xref

try:
    import ida_allins
except ImportError:
    import idaapi as ida_allins

from . import ida_compat
from .logging_utils import debug_print


def discover_gs_cookie_checkers(cookie_va: Optional[int]) -> Set[int]:
    """Structurally discover module GS cookie-checker function EAs (x86/x64).

    A cookie-checker function compares a register against the PE Load Config
    ``SecurityCookie`` VA (``NN_cmp``) without writing ``cookie_va``.
    """
    checkers: Set[int] = set()
    if not cookie_va or cookie_va == ida_idaapi.BADADDR:
        return checkers
    if not ida_compat.is_x86_family():
        return checkers

    try:
        writers: Set[int] = set()
        cmp_funcs: Set[int] = set()
        xb = ida_xref.xrefblk_t()
        if xb.first_to(cookie_va, ida_xref.XREF_DATA):
            while True:
                fea = ida_compat.get_func_start(xb.frm)
                if fea != ida_idaapi.BADADDR:
                    insn = ida_ua.insn_t()
                    if ida_ua.decode_insn(insn, xb.frm):
                        if insn.itype == ida_allins.NN_cmp:
                            cmp_funcs.add(fea)
                        elif insn.Op1.type == ida_ua.o_mem and insn.Op1.addr == cookie_va:
                            writers.add(fea)
                if not xb.next_to():
                    break
        checkers = cmp_funcs - writers
    except Exception as e:
        debug_print(f"WARNING - Failed discovering GS cookie checkers: {e}")
    return checkers


_GS_PROLOG_HELPER_CACHE: Dict[int, Set[int]] = {}


def discover_gs_prolog_helpers(
    cookie_va: Optional[int],
    checker_eas: Optional[Set[int]] = None,
) -> Set[int]:
    """Structurally discover x86/x64 GS prolog helpers (e.g. ``__SEH_prolog4_GS``).

    A GS prolog helper loads ``cookie_va``, XORs it with a register, stores it
    to a stack frame displacement (``o_displ``), does not write or compare
    ``cookie_va``, does not call a cookie checker, and is a compact helper
    (``size <= 256`` bytes).
    """
    if not cookie_va or cookie_va == ida_idaapi.BADADDR or not ida_compat.is_x86_family():
        return set()
    cached = _GS_PROLOG_HELPER_CACHE.get(cookie_va)
    if cached is not None:
        return cached

    checkers = checker_eas or set()
    helpers: Set[int] = set()
    try:
        candidate_eas: Set[int] = set()
        xb = ida_xref.xrefblk_t()
        if xb.first_to(cookie_va, ida_xref.XREF_DATA):
            while True:
                fea = ida_compat.get_func_start(xb.frm)
                if fea != ida_idaapi.BADADDR and fea not in checkers:
                    candidate_eas.add(fea)
                if not xb.next_to():
                    break

        for fea in candidate_eas:
            fi = ida_compat.get_func_info(fea)
            if not fi or fi.size <= 0 or fi.size > 256:
                continue
            cookie_regs: Set[int] = set()
            xored_regs: Set[int] = set()
            stored_displ = False
            disqualified = False
            for iea in ida_compat.iter_func_items(fea):
                insn = ida_ua.insn_t()
                if not ida_ua.decode_insn(insn, iea):
                    continue
                if insn.Op1.type == ida_ua.o_mem and insn.Op1.addr == cookie_va:
                    disqualified = True
                    break
                if insn.itype == ida_allins.NN_cmp and (
                    (insn.Op1.type == ida_ua.o_mem and insn.Op1.addr == cookie_va)
                    or (insn.Op2.type == ida_ua.o_mem and insn.Op2.addr == cookie_va)
                ):
                    disqualified = True
                    break
                if (ida_idp.is_call_insn(insn) or insn.itype == ida_allins.NN_jmp) and insn.Op1.type in (
                    ida_ua.o_near,
                    ida_ua.o_far,
                ):
                    if insn.Op1.addr in checkers:
                        disqualified = True
                        break
                if (
                    insn.itype == ida_allins.NN_mov
                    and insn.Op1.type == ida_ua.o_reg
                    and insn.Op2.type == ida_ua.o_mem
                    and insn.Op2.addr == cookie_va
                ):
                    cookie_regs.add(insn.Op1.reg)
                    xored_regs.discard(insn.Op1.reg)
                elif (
                    insn.itype == ida_allins.NN_xor
                    and insn.Op1.type == ida_ua.o_reg
                    and insn.Op1.reg in cookie_regs
                ):
                    xored_regs.add(insn.Op1.reg)
                elif (
                    insn.itype == ida_allins.NN_mov
                    and insn.Op1.type == ida_ua.o_displ
                    and insn.Op2.type == ida_ua.o_reg
                    and insn.Op2.reg in xored_regs
                ):
                    stored_displ = True
                elif insn.Op1.type == ida_ua.o_reg and (
                    insn.get_canon_feature() & getattr(ida_idp, "CF_CHG1", 0x00004)
                ):
                    # Kill overwritten register so clobbered values (e.g. non-GS __SEH_prolog4
                    # reloading scope table into eax before mov [ebp-8], eax) are never misread.
                    cookie_regs.discard(insn.Op1.reg)
                    xored_regs.discard(insn.Op1.reg)

            if not disqualified and stored_displ:
                helpers.add(fea)
    except Exception as e:
        debug_print(f"WARNING - Failed discovering GS prolog helpers: {e}")

    _GS_PROLOG_HELPER_CACHE[cookie_va] = helpers
    return helpers


def _detect_structural_gs_cookie(
    func_ea: int,
    has_frame: bool,
    cookie_va: Optional[int],
    checker_eas: Set[int],
) -> Tuple[bool, str]:
    """3-part ISA-level structural GS canary detector (x86/x64).

    Requires either:
      - Direct GS prolog/epilog:
          1. Loads PE LoadConfig ``cookie_va`` (``NN_mov reg, [cookie_va]``),
             does not write ``cookie_va``, and is not itself a checker/prolog helper.
          2. Stores the loaded cookie register (directly or after ``NN_xor``)
             into one of its own stack frame variables (``calc_stkvar_struc_offset``).
          3. Calls or tail-jumps to a structurally discovered cookie checker
             (or performs an inline ``NN_cmp`` on ``cookie_va`` followed by a branch
             to a non-returning handler).
      - Or calls a structurally discovered GS prolog helper (e.g. ``__SEH_prolog4_GS``)
        without writing ``cookie_va``.
    """
    if not ida_compat.is_x86_family():
        return False, "unsupported_arch"
    if not cookie_va or cookie_va == ida_idaapi.BADADDR:
        return False, "no_load_config_cookie"
    prolog_helpers = discover_gs_prolog_helpers(cookie_va, checker_eas)
    if func_ea in checker_eas or func_ea in prolog_helpers or not has_frame:
        return False, "none"

    cookie_regs: Set[int] = set()
    xored_regs: Set[int] = set()
    stk_cookie_offs: Set[int] = set()
    writes_cookie = False
    calls_checker = False
    calls_prolog_helper = False
    inline_cmp_cookie = False
    calls_noret = False

    for iea in ida_compat.iter_func_items(func_ea):
        insn = ida_ua.insn_t()
        if not ida_ua.decode_insn(insn, iea):
            continue

        if insn.Op1.type == ida_ua.o_mem and insn.Op1.addr == cookie_va:
            writes_cookie = True
            break

        if (
            insn.itype == ida_allins.NN_mov
            and insn.Op1.type == ida_ua.o_reg
            and insn.Op2.type == ida_ua.o_mem
            and insn.Op2.addr == cookie_va
        ):
            cookie_regs.add(insn.Op1.reg)
        elif (
            insn.itype == ida_allins.NN_xor
            and insn.Op1.type == ida_ua.o_reg
            and insn.Op1.reg in cookie_regs
        ):
            xored_regs.add(insn.Op1.reg)
        elif (
            insn.itype == ida_allins.NN_mov
            and insn.Op1.type == ida_ua.o_displ
            and insn.Op2.type == ida_ua.o_reg
            and insn.Op2.reg in (xored_regs | cookie_regs)
        ):
            off = ida_compat.calc_stkvar_struc_offset(func_ea, insn, 0)
            if off != ida_idaapi.BADADDR:
                stk_cookie_offs.add(off)
        elif insn.itype == ida_allins.NN_cmp and (
            (insn.Op1.type == ida_ua.o_mem and insn.Op1.addr == cookie_va)
            or (insn.Op2.type == ida_ua.o_mem and insn.Op2.addr == cookie_va)
        ):
            inline_cmp_cookie = True
        elif (ida_idp.is_call_insn(insn) or insn.itype == ida_allins.NN_jmp) and insn.Op1.type in (
            ida_ua.o_near,
            ida_ua.o_far,
        ):
            target = insn.Op1.addr
            if target in checker_eas:
                calls_checker = True
            elif target in prolog_helpers:
                calls_prolog_helper = True
            elif inline_cmp_cookie:
                t_info = ida_compat.get_func_info(target)
                if t_info and not t_info.does_return:
                    calls_noret = True
        elif insn.Op1.type == ida_ua.o_reg and (
            insn.get_canon_feature() & getattr(ida_idp, "CF_CHG1", 0x00004)
        ):
            cookie_regs.discard(insn.Op1.reg)
            xored_regs.discard(insn.Op1.reg)

    if writes_cookie:
        return False, "none"
    if stk_cookie_offs and (calls_checker or (inline_cmp_cookie and calls_noret)):
        return True, "structural_gs_cookie"
    if calls_prolog_helper:
        return True, "structural_gs_prolog_helper"
    return False, "none"


def _format_tryblk_range(r: Any) -> List[Optional[str]]:
    """Format a tryblk range, clamping ``BADADDR`` end_ea to the funclet end or ``None``."""
    s = int(r.start_ea)
    e = int(r.end_ea)
    if e == ida_idaapi.BADADDR:
        fi = ida_compat.get_func_info(s)
        if fi and fi.start_ea <= s < fi.end_ea:
            e = int(fi.end_ea)
        else:
            return [f"0x{s:X}", None]
    return [f"0x{s:X}", f"0x{e:X}"]


def _extract_tryblks(func_ea: int) -> List[Dict[str, Any]]:
    """Extract deduplicated SEH and C++ exception handlers across all chunks of *func_ea*."""
    handlers: List[Dict[str, Any]] = []
    seen_keys = set()
    try:
        rangeset = ida_compat.get_func_ranges(func_ea)
        for rng in rangeset:
            tbv = ida_tryblks.tryblks_t()
            count = ida_tryblks.get_tryblks(tbv, rng)
            if count <= 0:
                continue
            for tb in tbv:
                try_ranges = tuple((int(r.start_ea), int(r.end_ea)) for r in tb)
                kind = "seh" if tb.is_seh() else ("cpp" if tb.is_cpp() else "unknown")
                dedup_key = (int(tb.level), kind, try_ranges)
                if dedup_key in seen_keys:
                    continue
                seen_keys.add(dedup_key)

                entry: Dict[str, Any] = {
                    "kind": kind,
                    "level": int(tb.level),
                    "try_ranges": [_format_tryblk_range(r) for r in tb],
                }
                if tb.is_seh():
                    seh = tb.seh()
                    entry["filter_ranges"] = [
                        _format_tryblk_range(r)
                        for r in getattr(seh, "filter", [])
                    ]
                    entry["handler_ranges"] = [
                        _format_tryblk_range(r)
                        for r in seh
                    ]
                    entry["seh_code"] = int(getattr(seh, "seh_code", 0))
                elif tb.is_cpp():
                    catches = []
                    for c in tb.cpp():
                        catches.append({
                            "type_id": int(getattr(c, "type_id", 0)),
                            "obj_offset": int(getattr(c, "obj", 0)),
                            "handler_ranges": [
                                _format_tryblk_range(r)
                                for r in c
                            ],
                        })
                    entry["catches"] = catches
                handlers.append(entry)
    except Exception as e:
        debug_print(f"TRACE - Failed extracting tryblks for 0x{func_ea:X}: {e}")
    return handlers


def _extract_frame_vars(func_ea: int, frame_tif: Any) -> List[Dict[str, Any]]:
    """Extract typed stack frame variables and distances to return address."""
    retaddr_off = ida_compat.frame_off_retaddr(func_ea)
    has_retaddr = retaddr_off != ida_idaapi.BADADDR
    members: List[Any] = []
    try:
        members = list(frame_tif.iter_struct())
    except (TypeError, AttributeError):
        udt = ida_typeinf.udt_type_data_t()
        if frame_tif.get_udt_details(udt):
            members = [udt[i] for i in range(udt.size())]

    stack_vars: List[Dict[str, Any]] = []
    for udm in members:
        if hasattr(udm, "is_special_member") and udm.is_special_member():
            continue
        if hasattr(udm, "is_gap") and udm.is_gap():
            continue
        off_bytes = int(udm.offset) // 8
        size_bytes = int(udm.size) // 8
        tif = getattr(udm, "type", None)
        is_array = bool(tif.is_array()) if tif and hasattr(tif, "is_array") else False
        is_struct = bool(tif.is_udt()) if tif and hasattr(tif, "is_udt") else False
        var_entry: Dict[str, Any] = {
            "name": udm.name or "",
            "type": tif.dstr() if tif and hasattr(tif, "dstr") else "",
            "offset_bytes": off_bytes,
            "size_bytes": size_bytes,
            "is_array": is_array,
            "is_struct": is_struct,
        }
        if has_retaddr:
            var_entry["dist_to_retaddr"] = int(retaddr_off - off_bytes)
        if is_array or is_struct:
            try:
                xrefs = ida_frame.xreflist_t()
                ida_compat.build_stkvar_xrefs(xrefs, func_ea, off_bytes, off_bytes + max(size_bytes, 1))
                var_entry["xref_count"] = len(xrefs)
            except Exception:
                pass
        stack_vars.append(var_entry)
        if len(stack_vars) >= 256:
            break
    return stack_vars


def _extract_prototype_details(func_ea: int) -> Tuple[int, int, Dict[str, Any]]:
    """Extract legacy args_size, authoritative stack_args_size, and structured prototype metadata.

    Tries ``ida_nalt.get_tinfo`` BEFORE ``ida_typeinf.guess_tinfo``.
    """
    legacy_args_size = 0
    stack_args_size = 0
    proto_meta: Dict[str, Any] = {
        "calling_convention": None,
        "arg_count": 0,
        "arg_details": [],
        "type_provenance": "none",
    }

    tif = ida_typeinf.tinfo_t()
    got_tinfo = bool(ida_nalt.get_tinfo(tif, func_ea))
    if got_tinfo:
        if hasattr(ida_nalt, "is_type_determined_by_hexrays") and ida_nalt.is_type_determined_by_hexrays(func_ea):
            proto_meta["type_provenance"] = "hexrays_determined"
        elif hasattr(ida_nalt, "is_type_guessed_by_ida") and ida_nalt.is_type_guessed_by_ida(func_ea):
            proto_meta["type_provenance"] = "ida_guessed"
        else:
            proto_meta["type_provenance"] = "definite"
    elif ida_typeinf.guess_tinfo(tif, func_ea):
        got_tinfo = True
        proto_meta["type_provenance"] = "guessed_fallback"

    if got_tinfo and hasattr(tif, "is_func") and tif.is_func():
        funcdata = ida_typeinf.func_type_data_t()
        gtd_flags = getattr(ida_typeinf, "GTD_CALC_ARGLOCS", 0)
        if tif.get_func_details(funcdata, gtd_flags):
            proto_meta["calling_convention"] = int(funcdata.get_cc()) if hasattr(funcdata, "get_cc") else None
            proto_meta["arg_count"] = int(funcdata.size())
            stack_args_size = int(getattr(funcdata, "stkargs", 0) or 0)
            stk_sum = 0
            arg_details: List[Dict[str, Any]] = []
            for i in range(funcdata.size()):
                arg = funcdata[i]
                arg_size = None
                if arg.type:
                    raw_sz = arg.type.get_size()
                    if raw_sz is not None and raw_sz != -1 and raw_sz != ida_idaapi.BADADDR:
                        arg_size = int(raw_sz)
                        legacy_args_size += arg_size
                argloc = getattr(arg, "argloc", None)
                loc_str = ""
                on_stack = False
                if argloc is not None:
                    if hasattr(argloc, "is_stkoff") and argloc.is_stkoff():
                        on_stack = True
                        loc_str = f"stack+0x{int(argloc.stkoff()):X}"
                    elif hasattr(argloc, "is_reg1") and argloc.is_reg1():
                        loc_str = f"reg:{int(argloc.reg1())}"
                    elif hasattr(argloc, "is_scattered") and argloc.is_scattered():
                        loc_str = "scattered"
                if on_stack and arg_size:
                    stk_sum += arg_size
                arg_details.append({
                    "name": arg.name or f"a{i + 1}",
                    "type": arg.type.dstr() if arg.type and hasattr(arg.type, "dstr") else "",
                    "size": arg_size,
                    "location": loc_str,
                    "is_ptr": bool(arg.type.is_ptr()) if arg.type and hasattr(arg.type, "is_ptr") else False,
                    "is_funcptr": bool(arg.type.is_funcptr()) if arg.type and hasattr(arg.type, "is_funcptr") else False,
                })
            if stack_args_size == 0 and stk_sum > 0:
                stack_args_size = stk_sum
            proto_meta["arg_details"] = arg_details

    return legacy_args_size, stack_args_size, proto_meta


def extract_stack_frame_info(
    function_ea: int,
    security_cookie_va: Optional[int] = None,
    cookie_checker_eas: Optional[Set[int]] = None,
) -> Optional[Dict[str, Any]]:
    """
    Extracts structural stack frame, exception handler, prototype, and GS cookie
    information for the function at *function_ea*.
    """
    debug_print(f"TRACE - Starting: extract_stack_frame_info for 0x{function_ea:X}")
    start_time = time.time()
    try:
        func_info = ida_compat.get_func_info(function_ea)
        if not func_info:
            return None

        func_ea = func_info.start_ea
        legacy_args_size, stack_args_size, proto_meta = _extract_prototype_details(func_ea)

        frame_tif = ida_typeinf.tinfo_t()
        has_frame = ida_compat.get_func_frame(frame_tif, func_ea)
        stack_vars = _extract_frame_vars(func_ea, frame_tif) if has_frame else []

        checkers = cookie_checker_eas if cookie_checker_eas is not None else discover_gs_cookie_checkers(security_cookie_va)
        has_gs_cookie, canary_evidence = _detect_structural_gs_cookie(
            func_ea, has_frame, security_cookie_va, checkers
        )

        exception_handlers = _extract_tryblks(func_ea)
        has_eh_metadata = bool(exception_handlers or func_info.is_unwind or func_info.is_catch)

        frame_info: Dict[str, Any] = {
            "semantics_version": 2,
            "local_vars_size": int(func_info.frsize),
            "args_size": legacy_args_size,
            "stack_args_size": stack_args_size,
            "has_canary": has_gs_cookie,
            "has_gs_cookie": has_gs_cookie,
            "canary_evidence": canary_evidence,
            "saved_regs_size": int(func_info.frregs),
            "exception_handler": has_eh_metadata,
            "has_eh_metadata": has_eh_metadata,
            "exception_handlers": exception_handlers,
            "frame_pointer_present": bool(func_info.uses_frame),
            "fuzzy_sp": bool(func_info.has_fuzzy_sp),
            "stack_vars": stack_vars,
            "calling_convention": proto_meta["calling_convention"],
            "arg_count": proto_meta["arg_count"],
            "arg_details": proto_meta["arg_details"],
            "type_provenance": proto_meta["type_provenance"],
        }

        duration = time.time() - start_time
        debug_print(f"TRACE - Finished: extract_stack_frame_info for 0x{function_ea:X}. Duration: {duration:.4f}s")
        return frame_info

    except Exception as e:
        debug_print(f"ERROR - Failed to extract stack frame info for 0x{function_ea:X}: {e}")
        return None
