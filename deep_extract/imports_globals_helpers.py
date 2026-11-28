"""Pure, IDA-free helpers for populating the structured ``imports`` and
``globals`` tables (schema v3/v4).

These helpers are deliberately kept free of any IDA Pro imports so they can be
unit-tested outside the IDA environment. The caller (``pe_context_extractor``)
is responsible for parsing the source JSON and for the IDA-dependent
enrichment (segment/item size and permissions) that happens in the extraction
loop.
"""

from typing import Any, Dict, List, Optional, Set, Tuple

from . import constants


def _norm_import_func_key(name: str) -> str:
    """Normalize import function names across x86 stdcall/cdecl/IDA decorations for dedup."""
    s = constants._strip_import_prefix(name or "").strip()
    if "(" in s and s.endswith(")"):
        s = s.split("(", 1)[0].strip()
    if "@" in s and s.startswith("_"):
        s = s[1:].split("@", 1)[0]
    return s.lower()


def _parse_import_ea(addr_raw: Any) -> Optional[int]:
    """Parse an import entry's ``address`` field (hex string or int) into an int EA."""
    if isinstance(addr_raw, bool):
        return None
    if isinstance(addr_raw, int):
        return addr_raw
    if isinstance(addr_raw, str) and addr_raw:
        try:
            return int(addr_raw, 16)
        except ValueError:
            return None
    return None


def combine_imports(
    regular_imports: list,
    delay_load_imports: list,
    delay_import_addresses: Optional[Set[int]] = None,
) -> list:
    """Combine regular (IDA) and delay-load (pefile) imports without duplicating ``.didat`` entries.

    IDA 9.5's ``enum_import_names`` often already enumerates delay-load IAT slots
    with ``is_delay_loaded = False``. This merges delay-load metadata by:
    1. Indexing ``regular_imports`` by exact integer EA (``by_ea``) in addition
       to normalized ``(module, function)`` across API-set buckets.
    2. Matching each delay-load entry by exact ``ea`` **first**, flipping
       ``is_delay_loaded = True`` in-place and backfilling missing ``ordinal`` /
       ``raw_module_name`` metadata.
    3. Falling back to normalized ``(module, function)`` matching only when the
       existing slot has no conflicting distinct EA.
    4. Appending genuinely unmatched delay-load entries (e.g. ordinal or split
       ``.didat`` slots) with their rebased ``"address": "0x..."`` intact so
       ``flatten_imports_rows`` populates non-null ``imports.iat_ea``.
    """
    if not regular_imports:
        regular_imports = []
    if not delay_load_imports:
        delay_load_imports = []

    delay_eas = delay_import_addresses or set()
    for mod in regular_imports:
        for func in mod.get("functions", []):
            ea_val = _parse_import_ea(func.get("address"))
            func["is_delay_loaded"] = bool(ea_val is not None and ea_val in delay_eas)

    if not delay_load_imports:
        return regular_imports

    if not regular_imports:
        for mod in delay_load_imports:
            for func in mod.get("functions", []):
                func["is_delay_loaded"] = True
        return delay_load_imports

    by_ea: Dict[int, Tuple[Dict[str, Any], Dict[str, Any]]] = {}
    by_mod_and_func: Dict[Tuple[str, str], List[Tuple[Dict[str, Any], Dict[str, Any]]]] = {}
    by_func_only: Dict[str, List[Tuple[Dict[str, Any], Dict[str, Any]]]] = {}
    by_raw_mod: Dict[str, Dict[str, Any]] = {}
    by_res_mod: Dict[str, Dict[str, Any]] = {}

    for mod in regular_imports:
        res_key = (mod.get("module_name") or "").lower()
        raw_key = (mod.get("raw_module_name") or res_key).lower()
        by_raw_mod.setdefault(raw_key, mod)
        by_res_mod.setdefault(res_key, mod)
        for fn in mod.get("functions", []):
            ea_val = _parse_import_ea(fn.get("address"))
            if ea_val is not None:
                by_ea.setdefault(ea_val, (mod, fn))
            fk = _norm_import_func_key(
                fn.get("mangled_name") or fn.get("function_name") or fn.get("name") or ""
            )
            if fk:
                by_mod_and_func.setdefault((res_key, fk), []).append((mod, fn))
                by_mod_and_func.setdefault((raw_key, fk), []).append((mod, fn))
                by_func_only.setdefault(fk, []).append((mod, fn))

    def _merge_delay_metadata(
        parent_mod: Dict[str, Any],
        existing_fn: Dict[str, Any],
        dll_entry: Dict[str, Any],
        delay_fn: Dict[str, Any],
    ) -> None:
        existing_fn["is_delay_loaded"] = True
        if existing_fn.get("ordinal") is None and delay_fn.get("ordinal") is not None:
            existing_fn["ordinal"] = delay_fn.get("ordinal")
        if not existing_fn.get("address") and delay_fn.get("address"):
            existing_fn["address"] = delay_fn.get("address")
        if not parent_mod.get("raw_module_name") and dll_entry.get("raw_module_name"):
            parent_mod["raw_module_name"] = dll_entry.get("raw_module_name")

    for dll in delay_load_imports:
        res_key = (dll.get("module_name") or "").lower()
        raw_key = (dll.get("raw_module_name") or res_key).lower()
        unmatched_funcs = []
        for func in dll.get("functions", []):
            func["is_delay_loaded"] = True
            func_ea = _parse_import_ea(func.get("address"))

            # 1. Exact integer EA match first.
            if func_ea is not None and func_ea in by_ea:
                parent_mod, existing_fn = by_ea[func_ea]
                _merge_delay_metadata(parent_mod, existing_fn, dll, func)
                continue

            # 2. Fallback to normalized (module, function) match when compatible.
            fk = _norm_import_func_key(
                func.get("mangled_name") or func.get("function_name") or func.get("name") or ""
            )
            candidates = (
                by_mod_and_func.get((raw_key, fk))
                or by_mod_and_func.get((res_key, fk))
                or []
            )
            if not candidates and fk:
                # If already matched via exact delay_import_addresses in another API-set bucket, don't duplicate
                candidates = [
                    pair for pair in by_func_only.get(fk, [])
                    if pair[1].get("is_delay_loaded")
                ]

            if func_ea is not None and candidates:
                # Never merge a distinct .didat slot EA onto a regular import with a different EA
                compatible = []
                for pair in candidates:
                    existing_ea = _parse_import_ea(pair[1].get("address"))
                    if existing_ea is None or existing_ea == func_ea:
                        compatible.append(pair)
                candidates = compatible

            if candidates:
                for parent_mod, existing_fn in candidates:
                    _merge_delay_metadata(parent_mod, existing_fn, dll, func)
            else:
                unmatched_funcs.append(func)

        if unmatched_funcs:
            target_mod = by_raw_mod.get(raw_key) or by_res_mod.get(res_key)
            if target_mod is not None:
                if not target_mod.get("raw_module_name") and dll.get("raw_module_name"):
                    target_mod["raw_module_name"] = dll.get("raw_module_name")
                target_mod["functions"].extend(unmatched_funcs)
                dest_mod = target_mod
            else:
                new_mod = dict(dll)
                new_mod["functions"] = unmatched_funcs
                regular_imports.append(new_mod)
                by_raw_mod[raw_key] = new_mod
                by_res_mod[res_key] = new_mod
                dest_mod = new_mod

            for added_fn in unmatched_funcs:
                added_ea = _parse_import_ea(added_fn.get("address"))
                if added_ea is not None:
                    by_ea.setdefault(added_ea, (dest_mod, added_fn))

    return regular_imports


def flatten_imports_rows(imports_data: Any) -> List[tuple]:
    """Flatten the imports structure (module -> functions) into rows for the
    structured ``imports`` table.

    Applies guards for nullable ``address`` fields (e.g. legacy v3 delay-load
    entries or malformed descriptors) and for json_safety truncation markers
    (a trailing ``{'_truncated': True, ...}`` dict appended when imports exceed
    max_list_items). Schema v4 delay-load entries carry rebased hex ``.didat``
    slot addresses, yielding non-null integer ``iat_ea``.

    Returns rows as tuples matching the imports INSERT column order:
    (module_name, raw_module_name, is_api_set, is_delay_loaded,
     function_name, mangled_name, ordinal, iat_ea, function_signature_extended)
    """
    rows: List[tuple] = []
    if not isinstance(imports_data, list):
        return rows
    for mod in imports_data:
        # Skip non-module entries (e.g. json_safety trailing _truncated dict).
        if not isinstance(mod, dict) or 'functions' not in mod:
            continue
        module_name = mod.get('module_name')
        raw_module_name = mod.get('raw_module_name')
        is_api_set = mod.get('is_api_set')
        for imp in mod.get('functions', []) or []:
            if not isinstance(imp, dict):
                continue
            addr = imp.get('address')
            # Guard hex->int conversion so missing/None addresses yield NULL iat_ea
            # while valid hex strings (both regular IAT and v4 delay-load .didat slots)
            # yield exact integer EAs.
            iat_ea = int(addr, 16) if isinstance(addr, str) and addr else None
            rows.append((
                module_name,
                raw_module_name,
                is_api_set,
                imp.get('is_delay_loaded', False),
                imp.get('function_name'),
                imp.get('mangled_name'),
                imp.get('ordinal'),
                iat_ea,
                imp.get('function_signature_extended'),
            ))
    return rows


def merge_global_access(global_acc: Dict[int, Dict[str, Any]],
                         global_accesses: Any) -> None:
    """Merge one function's raw ``global_accesses`` list into the module-level
    accumulator dict keyed by EA.

    ``access_types`` is stored as a set so the final join ordering is
    deterministic (sorted at insert time). The name is backfilled from a
    non-placeholder source when the first sighting was a hex placeholder
    (xref_analysis.py guarantees a name, falling back to ``0x{ea:X}``).
    """
    if not isinstance(global_accesses, list):
        return
    for entry in global_accesses:
        if not isinstance(entry, dict):
            continue
        addr = entry.get('address')
        if not isinstance(addr, str) or not addr:
            continue
        try:
            ea = int(addr, 16)
        except ValueError:
            continue
        name = entry.get('name') or addr
        slot = global_acc.setdefault(ea, {'name': name, 'access_types': set()})
        # Prefer a non-placeholder name if the existing one is a hex placeholder.
        if (not slot['name'] or slot['name'].startswith('0x')) and name and not name.startswith('0x'):
            slot['name'] = name
        atype = entry.get('access_type')
        if isinstance(atype, str) and atype:
            slot['access_types'].add(atype)
