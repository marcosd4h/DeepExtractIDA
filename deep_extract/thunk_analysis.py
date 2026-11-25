"""
Thunk resolution utilities for PE binary analysis.
"""

from typing import Optional
import ida_idaapi
import ida_ua
import ida_idp

try:
    import ida_allins
except ImportError:
    import idaapi as ida_allins

from . import constants
from . import ida_compat
from .logging_utils import debug_print

# --- Thunk resolution configuration ---
_DEFAULT_THUNK_DEPTH = constants.DEFAULT_THUNK_DEPTH


def set_max_thunk_depth(depth: int) -> None:
    """Allow external scripts to override the maximum thunk-chase depth."""
    global _DEFAULT_THUNK_DEPTH
    try:
        depth_int = int(depth)
        if depth_int > 0:
            _DEFAULT_THUNK_DEPTH = depth_int
            debug_print(f"INFO - Thunk chase depth overridden -> {_DEFAULT_THUNK_DEPTH}")
    except Exception as e:
        debug_print(f"WARNING - Invalid thunk depth '{depth}': {e}")


def _get_max_thunk_depth() -> int:
    """Internal helper - determine the current configured thunk chase depth."""
    return _DEFAULT_THUNK_DEPTH


def resolve_thunk_target(thunk_ea: int, max_depth: Optional[int] = None) -> int:
    """
    Resolves a thunk function to its final target by following the chain.

    Uses IDA's canonical ``calc_thunk_function_target`` / ``calc_thunk_func_target``
    API via ``ida_compat.resolve_thunk_once`` (normalizing its 2-tuple return),
    falling back to instruction decoding only when the kernel resolver returns
    BADADDR.
    """
    if max_depth is None:
        max_depth = _get_max_thunk_depth()
    visited = set()
    current_ea = thunk_ea

    for _ in range(max_depth):
        if current_ea in visited:
            debug_print(f"TRACE - Thunk cycle detected at 0x{current_ea:X}. Stopping resolution.")
            break
        visited.add(current_ea)

        func_info = ida_compat.get_func_info(current_ea)
        if not func_info or not func_info.is_thunk:
            break

        # Primary: IDA's canonical thunk target resolver
        target, _ptr_ea = ida_compat.resolve_thunk_once(current_ea)
        if target != ida_idaapi.BADADDR and target != current_ea:
            current_ea = target
            continue

        # Fallback: decode the entry instruction if kernel resolver returned BADADDR
        first_insn_ea = func_info.start_ea
        insn = ida_ua.insn_t()
        if ida_ua.decode_insn(insn, first_insn_ea):
            is_branch = ida_idp.is_indirect_jump_insn(insn) or ida_idp.is_call_insn(insn)
            if not is_branch and ida_compat.is_x86_family():
                is_branch = insn.itype == ida_allins.NN_jmp
            if is_branch:
                if insn.Op1.type in (ida_ua.o_near, ida_ua.o_far, ida_ua.o_mem):
                    target = insn.Op1.addr
                    if target != ida_idaapi.BADADDR and target != current_ea:
                        current_ea = target
                        continue
                elif insn.Op1.type == ida_ua.o_reg:
                    break
            else:
                break
        else:
            break

        break

    return current_ea
