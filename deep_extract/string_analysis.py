"""
String analysis utilities for PE binary analysis.
"""

import hashlib
import json
import os
import tempfile
import time
from typing import Dict, List, Optional, Set

import ida_bytes
import ida_idaapi
import ida_loader
import ida_nalt
import ida_strlist
import idautils

from . import ida_compat
from .logging_utils import debug_print, safe_decode


def _serialize_string_map(string_map: Dict[int, Set[str]]) -> str:
    """Serialize string map to JSON (int keys -> str keys, sets -> sorted lists)."""
    serializable = {str(k): sorted(v) for k, v in string_map.items()}
    return json.dumps(serializable, ensure_ascii=False)


def _deserialize_string_map(data: str) -> Dict[int, Set[str]]:
    """Deserialize string map from JSON back to Dict[int, Set[str]]."""
    raw = json.loads(data)
    return {int(k): set(v) for k, v in raw.items()}


def _configure_strlist_options() -> None:
    """Ensure IDA's string list includes ASCII, UTF-16, and UTF-32 string types."""
    try:
        opts = ida_strlist.get_strlist_options()
        if opts is not None and hasattr(opts, "strtypes"):
            desired = [ida_nalt.STRTYPE_C, ida_nalt.STRTYPE_C_16]
            if hasattr(ida_nalt, "STRTYPE_C_32"):
                desired.append(ida_nalt.STRTYPE_C_32)
            existing = list(opts.strtypes)
            changed = False
            for st in desired:
                if st not in existing:
                    opts.strtypes.push_back(st)
                    changed = True
            if changed or ida_strlist.get_strlist_qty() == 0:
                ida_strlist.build_strlist()
        else:
            ida_strlist.build_strlist()
    except Exception as e:
        debug_print(f"TRACE - Could not update strlist options: {e}")
        try:
            ida_strlist.build_strlist()
        except Exception:
            pass


def try_decode_ro_utf16_array(ea: int) -> Optional[str]:
    """Decode a read-only ``wchar_t[N]`` / 16-bit word array as a UTF-16LE string literal.

    IDA 9.5 frequently types ``L"..."`` literals in ``.rdata`` (or ``/MERGE:.rdata=.text``
    sections) as ``wchar_t[N]`` (``FF_WORD``) rather than ``FF_STRLIT``, omitting them
    from ``ida_strlist``.
    """
    try:
        flags = ida_bytes.get_full_flags(ea)
        if ida_bytes.is_code(flags) or not ida_bytes.is_word(flags):
            return None
        seg = ida_compat.get_segment_info(ea)
        if not seg or (seg.perm & 2):  # must be read-only (non-writable); .rdata may merge into .text
            return None
        raw_b = ida_bytes.get_strlit_contents(ea, -1, ida_nalt.STRTYPE_C_16)
        if not raw_b:
            return None
        s = safe_decode(raw_b)
        if not s or len(s) < 2:
            return None
        if not all(ch.isprintable() or ch in "\r\n\t" for ch in s):
            return None
        return s
    except Exception:
        return None


def _decode_strlist_item(item: ida_compat.StrListItem) -> Optional[str]:
    """Decode a normalized StrListItem, preferring synthetic/decompiler text when present."""
    if item.synthetic_text:
        s = item.synthetic_text
        return s if len(s) > 1 else None
    strtype = item.strtype if item.strtype is not None and item.strtype >= 0 else ida_nalt.STRTYPE_C
    str_bytes = ida_bytes.get_strlit_contents(item.ea, item.length if item.length > 0 else -1, strtype)
    if not str_bytes:
        return None
    s = safe_decode(str_bytes)
    return s if (s and len(s) > 1) else None


def _compute_cache_key(
    input_file_sha256: Optional[str],
    idb_path: str,
    post_decompile: bool,
) -> str:
    """Build deterministic cache key immune to idb_mtime == 0 on fresh/unsaved IDBs."""
    if not input_file_sha256:
        input_file = ida_nalt.get_input_file_path() or ""
        if input_file and os.path.exists(input_file):
            h = hashlib.sha256()
            try:
                with open(input_file, "rb") as fh:
                    for chunk in iter(lambda: fh.read(65536), b""):
                        h.update(chunk)
                input_file_sha256 = h.hexdigest()
            except OSError:
                input_file_sha256 = hashlib.sha256(input_file.encode("utf-8", "replace")).hexdigest()
        else:
            input_file_sha256 = hashlib.sha256(input_file.encode("utf-8", "replace")).hexdigest()

    key_material = f"{input_file_sha256}|{idb_path}|{ida_compat.get_sdk_version()}|post={int(post_decompile)}"
    return hashlib.sha256(key_material.encode("utf-8", "replace")).hexdigest()[:24]


def build_string_map(
    cache_file: Optional[str] = None,
    use_cache: bool = True,
    input_file_sha256: Optional[str] = None,
    post_decompile: bool = False,
) -> Dict[int, Set[str]]:
    """
    Builds a map of all string literals in the binary to the functions that reference them.

    Uses ``ida_strlist`` configured for ASCII/UTF-16/UTF-32 and ``ida_compat.iter_strlist_items()``
    (capturing IDA 9.5 synthetic/decompiler strings when present). Cache validity is keyed on
    ``(input_file_sha256, idb_path, sdk_version, post_decompile)`` so freshly created/unsaved IDBs
    never serve stale temp caches.
    """
    debug_print("TRACE - Starting: build_string_map")
    start_time = time.time()

    idb_path = ida_loader.get_path(ida_loader.PATH_TYPE_IDB) or ""
    if use_cache and cache_file is None:
        cache_key = _compute_cache_key(input_file_sha256, idb_path, post_decompile)
        cache_file = os.path.join(tempfile.gettempdir(), f"ida_string_map_{cache_key}.json")

    if use_cache and cache_file and os.path.exists(cache_file):
        try:
            idb_mtime = os.path.getmtime(idb_path) if idb_path and os.path.exists(idb_path) else None
            cache_mtime = os.path.getmtime(cache_file)
            # Only trust cache when IDB exists on disk and cache is strictly newer
            if idb_mtime is not None and cache_mtime > idb_mtime:
                debug_print(f"Loading string map from cache: {cache_file}")
                with open(cache_file, "r", encoding="utf-8") as f:
                    cached_data = _deserialize_string_map(f.read())
                duration = time.time() - start_time
                debug_print(f"TRACE - Loaded cached string map in {duration:.4f}s")
                return cached_data
            debug_print("Cache is stale or IDB not yet saved; rebuilding string map...")
        except Exception as e:
            debug_print(f"WARNING - Could not load string map cache: {e}. Building fresh.")

    string_map: Dict[int, Set[str]] = {}
    string_count = 0
    xref_count = 0

    try:
        _configure_strlist_options()
        total_strings = ida_strlist.get_strlist_qty()
        debug_print(f"Processing {total_strings} string literals...")

        def _link_string_and_tails(base_ea: int, text: str, char_width: int) -> int:
            added = 0
            for xref in idautils.XrefsTo(base_ea):
                func_ea = ida_compat.get_func_start(xref.frm)
                if func_ea != ida_idaapi.BADADDR:
                    string_map.setdefault(func_ea, set()).add(text)
                    added += 1
            # Also capture compiler string-pooling tail-shared references (e.g. aPartition+2 -> "Partition")
            if char_width in (1, 2) and len(text) >= 3:
                max_tail = min(len(text) - 2, 64)
                for ch_idx in range(1, max_tail + 1):
                    tail_ea = base_ea + ch_idx * char_width
                    tail_text = text[ch_idx:]
                    for xref in idautils.XrefsTo(tail_ea):
                        func_ea = ida_compat.get_func_start(xref.frm)
                        if func_ea != ida_idaapi.BADADDR:
                            string_map.setdefault(func_ea, set()).add(tail_text)
                            added += 1
            return added

        seen_eas: Set[int] = set()
        u16_base = ida_nalt.STRTYPE_C_16 & 0xFF
        c_base = ida_nalt.STRTYPE_C & 0xFF

        for idx, item in enumerate(ida_compat.iter_strlist_items()):
            try:
                seen_eas.add(item.ea)
                s = _decode_strlist_item(item)
                if not s:
                    continue
                string_count += 1
                st_low = (item.strtype & 0xFF) if (item.strtype is not None and item.strtype >= 0) else c_base
                cwidth = 2 if st_low == u16_base else (1 if st_low == c_base else 0)
                xref_count += _link_string_and_tails(item.ea, s, cwidth)

                if total_strings > 10000 and idx > 0 and idx % (total_strings // 10) == 0:
                    progress = (idx * 100) // total_strings
                    debug_print(f"String map progress: {progress}% ({idx}/{total_strings})")
            except Exception as e:
                debug_print(f"ERROR - Could not process string at {item.ea:X}: {e}")

        # Supplement ida_strlist with:
        #   1. Read-only FF_STRLIT items omitted by ida_strlist's default options
        #      (e.g. UTF-16LE STRTYPE_C_16 on x86/x64 or short 2-4 char literals < minlen),
        #   2. Read-only wchar_t[N] (FF_WORD) UTF-16LE arrays typed by IDA 9.5 instead of FF_STRLIT.
        ro_extra_count = 0
        for seg in ida_compat.iter_segments():
            if seg.perm & 2:  # skip writable segments
                continue
            for head_ea in idautils.Heads(seg.start_ea, seg.end_ea):
                if head_ea in seen_eas:
                    continue
                flags = ida_bytes.get_full_flags(head_ea)
                if ida_bytes.is_code(flags):
                    continue
                if ida_bytes.is_strlit(flags):
                    st = ida_nalt.get_str_type(head_ea)
                    if st == ida_idaapi.BADADDR or st < 0:
                        st = ida_nalt.STRTYPE_C
                    raw_b = ida_bytes.get_strlit_contents(head_ea, -1, st)
                    if not raw_b:
                        continue
                    s = safe_decode(raw_b)
                    if not s or len(s) < 2 or not all(ch.isprintable() or ch in "\r\n\t" for ch in s):
                        continue
                    st_low = st & 0xFF
                    cwidth = 2 if st_low == u16_base else (1 if st_low == c_base else 0)
                    added = _link_string_and_tails(head_ea, s, cwidth)
                    if added > 0:
                        xref_count += added
                        ro_extra_count += 1
                elif ida_bytes.is_word(flags):
                    s = try_decode_ro_utf16_array(head_ea)
                    if not s:
                        continue
                    added = _link_string_and_tails(head_ea, s, 2)
                    if added > 0:
                        xref_count += added
                        ro_extra_count += 1

        debug_print(
            f"Processed {string_count} strlist + {ro_extra_count} RO strlit/UTF-16 items "
            f"with {xref_count} cross-references"
        )

        if use_cache and cache_file and idb_path and os.path.exists(idb_path):
            try:
                with open(cache_file, "w", encoding="utf-8") as f:
                    f.write(_serialize_string_map(string_map))
                debug_print(f"Saved string map cache to: {cache_file}")
            except Exception as e:
                debug_print(f"WARNING - Could not save string map cache to '{cache_file}': {e}")

    except Exception as e:
        import traceback
        debug_print(f"ERROR - Error building string map (processed {string_count} strings, {xref_count} xrefs): {e}")
        debug_print(traceback.format_exc())

    duration = time.time() - start_time
    debug_print(f"TRACE - Finished: build_string_map. Duration: {duration:.4f}s")
    return string_map


def collect_post_decompile_string_deltas(existing_map: Dict[int, Set[str]]) -> Dict[int, Set[str]]:
    """Rebuild ``ida_strlist`` after decompilation and return only newly discovered func->strings."""
    deltas: Dict[int, Set[str]] = {}
    try:
        before_qty = ida_strlist.get_strlist_qty()
        ida_strlist.build_strlist()
        after_qty = ida_strlist.get_strlist_qty()
        if after_qty <= before_qty:
            return deltas

        for item in ida_compat.iter_strlist_items():
            s = _decode_strlist_item(item)
            if not s:
                continue
            # Synthetic strings may live directly inside a function body (EA inside func)
            # or be referenced via XrefsTo(item.ea).
            owner_eas: Set[int] = set()
            direct_func = ida_compat.get_func_start(item.ea)
            if direct_func != ida_idaapi.BADADDR:
                owner_eas.add(direct_func)
            for xref in idautils.XrefsTo(item.ea):
                fea = ida_compat.get_func_start(xref.frm)
                if fea != ida_idaapi.BADADDR:
                    owner_eas.add(fea)

            for fea in owner_eas:
                existing = existing_map.get(fea)
                if not existing or s not in existing:
                    deltas.setdefault(fea, set()).add(s)
    except Exception as e:
        debug_print(f"WARNING - Failed collecting post-decompile string deltas: {e}")
    return deltas


def extract_function_strings(function_ea: int) -> List[str]:
    """Extracts all unique string literals referenced by a single function."""
    debug_print(f"TRACE - Starting: extract_function_strings for 0x{function_ea:X}")
    start_time = time.time()
    try:
        func_info = ida_compat.get_func_info(function_ea)
        if not func_info:
            return []

        strings: Set[str] = set()
        for item_ea in ida_compat.iter_func_items(func_info.start_ea):
            for xref in idautils.XrefsFrom(item_ea):
                target_addr = xref.to
                if ida_bytes.is_strlit(ida_bytes.get_full_flags(target_addr)):
                    strtype = ida_nalt.get_str_type(target_addr)
                    if strtype == ida_idaapi.BADADDR or strtype < 0:
                        strtype = ida_nalt.STRTYPE_C
                    str_bytes = ida_bytes.get_strlit_contents(target_addr, -1, strtype)
                    if str_bytes:
                        s = safe_decode(str_bytes)
                        if s and len(s) > 1:
                            strings.add(s)
                else:
                    s_u16 = try_decode_ro_utf16_array(target_addr)
                    if s_u16:
                        strings.add(s_u16)

        duration = time.time() - start_time
        debug_print(f"TRACE - Finished: extract_function_strings for 0x{function_ea:X}. Duration: {duration:.4f}s")
        return list(strings)
    except Exception as e:
        debug_print(f"ERROR - Failed to extract strings for function at 0x{function_ea:X}: {e}")
        import traceback
        debug_print(traceback.format_exc())
        return []
