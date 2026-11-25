"""
Lean, bounds-checked RTTI and local-type VTable inventory.

Built once per module from authoritative ground-truth sources only:
  1. IDA local types (``ida_typeinf.get_idati().numbered_types()``):
     ``is_cpp_struct()``, ``has_vftable()``, ``is_vftable()``,
     ``udm_t.is_baseclass()``, ``udm_t.is_vftable()``,
     ``get_vftable_ea()``, ``get_vftable_ordinal()``.
  2. Binary MSVC RTTI structures in read-only ``SEG_DATA`` segments
     (``RTTICompleteObjectLocator`` -> ``RTTITypeDescriptor`` ->
     ``RTTIClassHierarchyDescriptor`` -> ``RTTIBaseClassArray``),
     with strict bounds, overflow, and cycle guards for hostile PEs.

No speculative pointer-table guessing is performed.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

import ida_bytes
import ida_fixup
import ida_ida
import ida_idaapi
import ida_nalt
import ida_name
import ida_segment
import ida_typeinf
import ida_xref

from . import ida_compat
from . import thunk_analysis
from .logging_utils import debug_print


@dataclass
class VTableRecord:
    address: int
    class_name: str
    source: str  # "local_type" | "msvc_rtti"
    subobject_offset: int = 0
    locator_ea: int = ida_idaapi.BADADDR
    ordinal: int = 0
    slots: List[int] = field(default_factory=list)
    base_classes: List[str] = field(default_factory=list)


@dataclass
class RTTIInventory:
    vtables_by_ea: Dict[int, VTableRecord] = field(default_factory=dict)
    vtables_by_class: Dict[str, List[VTableRecord]] = field(default_factory=dict)
    rtti_enabled: bool = True

    def add_record(self, rec: VTableRecord) -> None:
        existing = self.vtables_by_ea.get(rec.address)
        if existing is None:
            self.vtables_by_ea[rec.address] = rec
            if rec.class_name:
                self.vtables_by_class.setdefault(rec.class_name, []).append(rec)
        else:
            # Merge richer metadata (e.g. local_type ordinal + RTTI base_classes)
            if not existing.ordinal and rec.ordinal:
                existing.ordinal = rec.ordinal
            if not existing.slots and rec.slots:
                existing.slots = rec.slots
            if not existing.base_classes and rec.base_classes:
                existing.base_classes = rec.base_classes
            if existing.locator_ea == ida_idaapi.BADADDR and rec.locator_ea != ida_idaapi.BADADDR:
                existing.locator_ea = rec.locator_ea


def _read_ptr(ea: int, is_64bit: bool) -> int:
    return int(ida_bytes.get_qword(ea)) if is_64bit else int(ida_bytes.get_dword(ea))


def _is_readonly_data_seg(seg: Optional[ida_compat.SegInfo]) -> bool:
    if seg is None:
        return False
    if seg.type != ida_segment.SEG_DATA:
        return False
    if not (seg.perm & ida_segment.SEGPERM_READ):
        return False
    if seg.perm & (ida_segment.SEGPERM_WRITE | ida_segment.SEGPERM_EXEC):
        return False
    return True


def _is_exec_code_target(ea: int) -> bool:
    if ea == 0 or ea == ida_idaapi.BADADDR:
        return False
    seg = ida_compat.get_segment_info(ea)
    if seg is None or not (seg.perm & ida_segment.SEGPERM_EXEC):
        return False
    if ida_compat.get_func_start(ea) != ida_idaapi.BADADDR:
        return True
    return bool(ida_bytes.is_code(ida_bytes.get_full_flags(ea)))


def _extract_vtable_slots_bounded(
    vtable_ea: int,
    seg: ida_compat.SegInfo,
    is_64bit: bool,
    has_fixups: bool,
    known_locator_eas: Set[int],
    max_slots: int = 512,
) -> List[int]:
    """Read vtable slot pointers bounded structurally by segment, fixups, code targets, and adjacent locators."""
    ptr_size = 8 if is_64bit else 4
    slots: List[int] = []
    cur = vtable_ea
    for idx in range(max_slots):
        if cur + ptr_size > seg.end_ea:
            break
        if idx > 0:
            # Stop at next RTTI locator pointer (cur == next_vtable - ptr_size)
            if cur in known_locator_eas:
                break
            # Stop if another code instruction loads cur as a separate table base (dr_O)
            xb = ida_xref.xrefblk_t()
            has_code_ref = False
            if xb.first_to(cur, ida_xref.XREF_DATA):
                while True:
                    if xb.type == ida_xref.dr_O:
                        src_seg = ida_compat.get_segment_info(xb.frm)
                        if src_seg and (src_seg.perm & ida_segment.SEGPERM_EXEC):
                            has_code_ref = True
                            break
                    if not xb.next_to():
                        break
            if has_code_ref:
                break

        if has_fixups and not ida_fixup.contains_fixups(cur, ptr_size):
            break
        target = _read_ptr(cur, is_64bit)
        if not _is_exec_code_target(target):
            break
        resolved = thunk_analysis.resolve_thunk_target(target)
        slots.append(resolved if resolved != ida_idaapi.BADADDR else target)
        cur += ptr_size
    return slots


def _read_bounded_cstr(ea: int, seg_end: int, max_len: int = 512) -> Optional[str]:
    """Read a NUL-terminated ASCII string bounded strictly inside [ea, seg_end)."""
    if ea >= seg_end:
        return None
    avail = min(max_len, seg_end - ea)
    raw = ida_bytes.get_bytes(ea, avail)
    if not raw:
        return None
    nul = raw.find(b"\x00")
    if nul <= 0:
        return None
    try:
        return raw[:nul].decode("ascii")
    except UnicodeDecodeError:
        return None


def _demangle_rtti_type_name(raw_desc_name: str) -> str:
    """Convert MSVC RTTI TypeDescriptor name (e.g. ``.?AVFoo@@``) via IDA demangler."""
    if not raw_desc_name.startswith((".?AV", ".?AU", ".?AW")):
        return ""
    # Prefix with '?' to let IDA's MSVC demangler decode class name structurally
    mangled = "?" + raw_desc_name[1:]
    demangled = ida_name.demangle_name(mangled, ida_name.MNG_SHORT_FORM)
    if demangled:
        for prefix in ("class ", "struct ", "union ", "enum "):
            if demangled.startswith(prefix):
                demangled = demangled[len(prefix):]
        return demangled.strip()
    # Structural strip of leading '.?AV'/'.?AU' and trailing '@@'
    core = raw_desc_name[4:]
    if core.endswith("@@"):
        core = core[:-2]
    parts = [p for p in core.split("@") if p]
    return "::".join(reversed(parts)) if parts else ""


def _collect_local_type_vtables(inv: RTTIInventory, is_64bit: bool, has_fixups: bool) -> None:
    """Source 1: Authoritative IDA local types (PDB / TIL / clang).

    Uses two passes so C++ struct ordinals appearing before their ``_vtbl``
    ordinals still attach their ``base_classes`` reliably.
    """
    try:
        til = ida_typeinf.get_idati()
        if not til or not hasattr(til, "numbered_types"):
            return
        struct_bases: Dict[str, List[str]] = {}
        for tif in til.numbered_types():
            if not tif:
                continue
            if tif.is_vftable():
                ordn = int(tif.get_ordinal() or 0)
                if ordn <= 0:
                    continue
                vt_ea = ida_typeinf.get_vftable_ea(ordn)
                if vt_ea == ida_idaapi.BADADDR:
                    continue
                seg = ida_compat.get_segment_info(vt_ea)
                slots = (
                    _extract_vtable_slots_bounded(vt_ea, seg, is_64bit, has_fixups, set())
                    if seg else []
                )
                tname = tif.get_type_name() or ""
                cls_name = tname[:-5] if tname.endswith("_vtbl") else tname
                inv.add_record(VTableRecord(
                    address=int(vt_ea),
                    class_name=cls_name,
                    source="local_type",
                    ordinal=ordn,
                    slots=slots,
                ))
            elif tif.is_cpp_struct() and tif.has_vftable():
                cls_name = tif.get_type_name() or ""
                bases: List[str] = []
                try:
                    members = list(tif.iter_struct())
                except (TypeError, AttributeError):
                    udt = ida_typeinf.udt_type_data_t()
                    members = [udt[i] for i in range(udt.size())] if tif.get_udt_details(udt) else []
                for udm in members:
                    if hasattr(udm, "is_baseclass") and udm.is_baseclass():
                        bname = udm.type.get_type_name() if udm.type else ""
                        if bname:
                            bases.append(bname)
                if cls_name and bases:
                    struct_bases[cls_name] = bases

        # Second pass: attach collected base classes regardless of ordinal order
        for cls_name, bases in struct_bases.items():
            for rec in inv.vtables_by_class.get(cls_name, []):
                if not rec.base_classes:
                    rec.base_classes = list(bases)
    except Exception as e:
        debug_print(f"TRACE - Local-type vtable inventory error: {e}")


def _collect_msvc_rtti_vtables(inv: RTTIInventory, is_64bit: bool, has_fixups: bool) -> None:
    """Source 2: Bounds-checked binary MSVC RTTI structures (works on stripped /GR binaries)."""
    ptr_size = 8 if is_64bit else 4
    image_base = int(ida_nalt.get_imagebase())
    visited_col: Set[int] = set()
    locator_eas: Set[int] = set()
    candidates: List[tuple] = []

    try:
        # Walk relocatable pointers in read-only SEG_DATA segments when fixups exist
        if not has_fixups:
            return
        fea = ida_fixup.get_first_fixup_ea()
        while fea != ida_idaapi.BADADDR:
            seg = ida_compat.get_segment_info(fea)
            if _is_readonly_data_seg(seg) and (fea % ptr_size == 0):
                col_ea = _read_ptr(fea, is_64bit)
                vtable_ea = fea + ptr_size
                if col_ea not in visited_col and vtable_ea + ptr_size <= seg.end_ea:
                    col_seg = ida_compat.get_segment_info(col_ea)
                    if _is_readonly_data_seg(col_seg) and col_ea + (24 if is_64bit else 20) <= col_seg.end_ea:
                        sig = int(ida_bytes.get_dword(col_ea))
                        expected_sig = 1 if is_64bit else 0
                        if sig == expected_sig:
                            offset = int(ida_bytes.get_dword(col_ea + 4))
                            if is_64bit:
                                td_rva = int(ida_bytes.get_dword(col_ea + 12))
                                chd_rva = int(ida_bytes.get_dword(col_ea + 16))
                                self_rva = int(ida_bytes.get_dword(col_ea + 20))
                                if self_rva == (col_ea - image_base) and td_rva > 0 and chd_rva > 0:
                                    td_ea = image_base + td_rva
                                    chd_ea = image_base + chd_rva
                                    valid_col = True
                                else:
                                    valid_col = False
                                    td_ea = chd_ea = ida_idaapi.BADADDR
                            else:
                                td_ea = int(ida_bytes.get_dword(col_ea + 12))
                                chd_ea = int(ida_bytes.get_dword(col_ea + 16))
                                valid_col = td_ea > image_base and chd_ea > image_base

                            if valid_col:
                                td_seg = ida_compat.get_segment_info(td_ea)
                                td_name_ea = td_ea + (16 if is_64bit else 8)
                                if td_seg and td_name_ea < td_seg.end_ea:
                                    raw_td_name = _read_bounded_cstr(td_name_ea, td_seg.end_ea)
                                    if raw_td_name and raw_td_name.startswith((".?AV", ".?AU")):
                                        first_slot = _read_ptr(vtable_ea, is_64bit)
                                        if _is_exec_code_target(first_slot):
                                            visited_col.add(col_ea)
                                            locator_eas.add(fea)
                                            candidates.append((vtable_ea, seg, col_ea, offset, raw_td_name, chd_ea))
            fea = ida_fixup.get_next_fixup_ea(fea)

        for vtable_ea, seg, col_ea, offset, raw_td_name, chd_ea in candidates:
            cls_name = _demangle_rtti_type_name(raw_td_name)
            base_classes: List[str] = []
            # Bounds-checked ClassHierarchyDescriptor -> BaseClassArray traversal
            chd_seg = ida_compat.get_segment_info(chd_ea)
            if _is_readonly_data_seg(chd_seg) and chd_ea + 16 <= chd_seg.end_ea:
                num_bases = int(ida_bytes.get_dword(chd_ea + 8))
                bca_val = int(ida_bytes.get_dword(chd_ea + 12))
                bca_ea = (image_base + bca_val) if is_64bit else bca_val
                bca_seg = ida_compat.get_segment_info(bca_ea)
                if _is_readonly_data_seg(bca_seg) and bca_ea < bca_seg.end_ea:
                    max_possible = (bca_seg.end_ea - bca_ea) // 4
                    if 0 < num_bases <= min(max_possible, 128):
                        seen_bcd: Set[int] = set()
                        for bi in range(num_bases):
                            bcd_val = int(ida_bytes.get_dword(bca_ea + bi * 4))
                            bcd_ea = (image_base + bcd_val) if is_64bit else bcd_val
                            if bcd_ea in seen_bcd:
                                break
                            seen_bcd.add(bcd_ea)
                            bcd_seg = ida_compat.get_segment_info(bcd_ea)
                            if not _is_readonly_data_seg(bcd_seg) or bcd_ea + 4 > bcd_seg.end_ea:
                                break
                            b_td_val = int(ida_bytes.get_dword(bcd_ea))
                            b_td_ea = (image_base + b_td_val) if is_64bit else b_td_val
                            b_td_seg = ida_compat.get_segment_info(b_td_ea)
                            b_name_ea = b_td_ea + (16 if is_64bit else 8)
                            if b_td_seg and b_name_ea < b_td_seg.end_ea:
                                b_raw = _read_bounded_cstr(b_name_ea, b_td_seg.end_ea)
                                if b_raw and b_raw.startswith((".?AV", ".?AU")):
                                    b_cls = _demangle_rtti_type_name(b_raw)
                                    if b_cls and b_cls != cls_name and b_cls not in base_classes:
                                        base_classes.append(b_cls)

            slots = _extract_vtable_slots_bounded(vtable_ea, seg, is_64bit, has_fixups, locator_eas)
            inv.add_record(VTableRecord(
                address=int(vtable_ea),
                class_name=cls_name,
                source="msvc_rtti",
                subobject_offset=offset,
                locator_ea=int(col_ea),
                slots=slots,
                base_classes=base_classes,
            ))
    except Exception as e:
        debug_print(f"TRACE - Binary MSVC RTTI inventory error: {e}")


def build_rtti_inventory() -> RTTIInventory:
    """Build the module-wide RTTI & local-type VTable inventory."""
    inv = RTTIInventory(
        rtti_enabled=bool(ida_ida.inf_handle_rtti()) if hasattr(ida_ida, "inf_handle_rtti") else True
    )
    is_64bit = bool(ida_ida.inf_is_64bit())
    has_fixups = ida_fixup.get_first_fixup_ea() != ida_idaapi.BADADDR
    _collect_local_type_vtables(inv, is_64bit, has_fixups)
    _collect_msvc_rtti_vtables(inv, is_64bit, has_fixups)
    debug_print(
        f"INFO - Built RTTI/local-type inventory: {len(inv.vtables_by_ea)} vtables, "
        f"{len(inv.vtables_by_class)} classes"
    )
    return inv
