"""Unit tests for Slice B: cli_args, AnalysisConfig dataclass to_dict, tracking_state,
and check_analyzed_files (pre-upgrade DBs, UTC lock age, NTFS identity, SQLite chunking).
"""

import dataclasses
import importlib.util
import json
import os
import pathlib
import sqlite3
import sys

import pytest

from deep_extract import cli_args
from deep_extract.config import (
    AnalysisConfig,
    NON_COMPARISON_FLAG_KEYS,
    NON_SERIALIZED_FIELDS,
    normalize_comparison_flags,
)
from deep_extract import tracking_state


CHECKER_PATH = pathlib.Path(__file__).resolve().parent.parent / "deep_extract" / "utils" / "check_analyzed_files.py"


def _load_checker():
    spec = importlib.util.spec_from_file_location("check_analyzed_files_under_test", str(CHECKER_PATH))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _create_preupgrade_11col_db(db_path: pathlib.Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path))
    conn.execute("""
        CREATE TABLE analyzed_files (
            file_path TEXT PRIMARY KEY NOT NULL,
            base_dir TEXT,
            file_name TEXT,
            file_extension TEXT,
            md5_hash TEXT,
            sha256_hash TEXT,
            analysis_db_path TEXT,
            status TEXT NOT NULL DEFAULT 'PENDING',
            analysis_flags TEXT,
            analysis_start_timestamp TIMESTAMP,
            analysis_completion_timestamp TIMESTAMP
        )
    """)
    conn.commit()
    return conn


# ---------------------------------------------------------------------------
# 1. CLI Parser <-> AnalysisConfig completeness & serialization hygiene
# ---------------------------------------------------------------------------

def test_parser_dests_cover_analysis_config_and_to_dict(tmp_path):
    parser = cli_args.build_argument_parser(require_sqlite_db=False)
    parsed = cli_args.parse_argv(["--no-hexrays-details", "--oversized-func-size", "65536"], require_sqlite_db=False)
    assert parsed is not None
    assert parsed["sqlite_db"] is None
    assert parsed["extract_hexrays_details"] is False
    assert parsed["oversized_func_size"] == 65536

    config_field_names = {f.name for f in dataclasses.fields(AnalysisConfig)}
    for action in parser._actions:
        if action.dest == "help":
            continue
        mapped = cli_args.CLI_DEST_TO_CONFIG_FIELD.get(action.dest, action.dest)
        assert mapped in config_field_names, f"Parser dest '{action.dest}' missing from AnalysisConfig"

    inp = tmp_path / "sample.dll"
    inp.write_bytes(b"MZ")
    cfg = AnalysisConfig.from_ida_args({"sqlite_db": str(tmp_path / "out.db")}, str(inp))
    # Populate transient runtime fields and verify to_dict() NEVER leaks them
    cfg.idb_cache_path = "idb_cache/temp_run1234.i64"
    cfg.file_hashes = {"md5": "abc", "sha256": "def"}
    d = cfg.to_dict()
    assert "idb_cache_path" not in d
    assert "file_hashes" not in d
    assert "run_id" not in d
    assert "lock_timeout_hours" not in d
    assert "max_failed_retries" not in d
    assert "cpp_output_dir" not in d
    assert "asm_output_dir" not in d


def test_parser_accepts_leading_dash_ida_extra_args():
    for argv, expected in [
        (["--ida-extra-args", "-Ohexrays:foo=bar"], "-Ohexrays:foo=bar"),
        (["--ida-extra-args=-Ohexrays:foo=bar"], "-Ohexrays:foo=bar"),
        (["--ida-extra-args", "-s"], "-s"),
        (["--ida-extra-args", "-d123"], "-d123"),
        (["--ida-extra-args=-dENABLE_INDEXER=NO -P+"], "-dENABLE_INDEXER=NO -P+"),
    ]:
        parsed = cli_args.parse_argv(argv, require_sqlite_db=False)
        assert parsed is not None, f"Failed to parse {argv}"
        assert parsed["ida_extra_args"] == expected


def test_min_call_conf_explicit_zero_raises(tmp_path):
    inp = tmp_path / "sample.dll"
    inp.write_bytes(b"MZ")
    with pytest.raises(ValueError, match="min_conf"):
        AnalysisConfig.from_ida_args({"sqlite_db": str(tmp_path / "out.db"), "min_call_conf": 0}, str(inp))


def test_legacy_stored_flags_compare_equal_to_default_run():
    legacy_stored = {
        "sqlite_db": "C:\\old\\x.db",
        "extract_dangerous_apis": True,
        "extract_strings": True,
        "extract_stack_frame": True,
        "extract_globals": True,
        "analyze_loops": True,
        "extract_pe_info": True,
        "extract_pe_metadata": True,
        "extract_advanced_pe": True,
        "extract_runtime_info": True,
        "generate_cpp": False,
        "generate_asm": False,
        "use_interprocedural_analysis": True,
        "thunk_depth": None,
        "min_conf": None,
        "loop_analysis_max_depth": None,
        "max_xrefs": None,
    }
    parsed_default = cli_args.parse_argv([], require_sqlite_db=False)
    current_comp = AnalysisConfig.comparison_flags_from_cli_args(parsed_default)
    assert normalize_comparison_flags(legacy_stored) == current_comp

    # Non-default new option MUST trigger mismatch
    parsed_custom = cli_args.parse_argv(["--no-hexrays-details"], require_sqlite_db=False)
    assert normalize_comparison_flags(legacy_stored) != AnalysisConfig.comparison_flags_from_cli_args(parsed_custom)


# ---------------------------------------------------------------------------
# 2. Shared tracking_state decision machine (COMPLETE, FAILED, ANALYZING, UTC)
# ---------------------------------------------------------------------------

def test_decide_file_action_complete_failed_and_analyzing():
    hashes = {"md5": "m1", "sha256": "s1"}
    comp = AnalysisConfig.comparison_flags_from_cli_args(cli_args.parse_argv([], require_sqlite_db=False))
    flags_json = json.dumps(comp, sort_keys=True)

    # COMPLETE unchanged -> skip
    d = tracking_state.decide_file_action(
        {"status": "COMPLETE", "md5_hash": "m1", "sha256_hash": "s1", "analysis_flags": flags_json},
        hashes, comp, normalize_comparison_flags,
    )
    assert d.needs_analysis is False

    # FAILED unchanged with max_failed_retries=1: failed_attempts=1 -> retry (1 <= 1), failed_attempts=2 -> stop
    d1 = tracking_state.decide_file_action(
        {"status": "FAILED", "md5_hash": "m1", "sha256_hash": "s1", "analysis_flags": flags_json, "failed_attempts": 1},
        hashes, comp, normalize_comparison_flags, max_failed_retries=1,
    )
    assert d1.needs_analysis is True and d1.next_failed_attempts == 1

    d2 = tracking_state.decide_file_action(
        {"status": "FAILED", "md5_hash": "m1", "sha256_hash": "s1", "analysis_flags": flags_json, "failed_attempts": 2},
        hashes, comp, normalize_comparison_flags, max_failed_retries=1,
    )
    assert d2.needs_analysis is False

    # FAILED with max_failed_retries=0: failed_attempts=1 -> 0 retries
    d0 = tracking_state.decide_file_action(
        {"status": "FAILED", "md5_hash": "m1", "sha256_hash": "s1", "analysis_flags": flags_json, "failed_attempts": 1},
        hashes, comp, normalize_comparison_flags, max_failed_retries=0,
    )
    assert d0.needs_analysis is False

    # FAILED when binary hash changed -> MUST re-analyze and reset failed_attempts to 0!
    d_patched = tracking_state.decide_file_action(
        {"status": "FAILED", "md5_hash": "old_m", "sha256_hash": "old_s", "analysis_flags": flags_json, "failed_attempts": 99},
        hashes, comp, normalize_comparison_flags, max_failed_retries=0,
    )
    assert d_patched.needs_analysis is True and d_patched.next_failed_attempts == 0

    # ANALYZING fresh UTC lock -> skip; unparseable timestamp -> conservative skip
    d_live = tracking_state.decide_file_action(
        {"status": "ANALYZING", "md5_hash": "m1", "sha256_hash": "s1", "analysis_flags": flags_json,
         "analysis_start_timestamp": "2026-11-25 12:00:00", "lock_age_hours": 0.05, "failed_attempts": 0},
        hashes, comp, normalize_comparison_flags, lock_timeout_hours=6.0,
    )
    assert d_live.needs_analysis is False

    d_bad_ts = tracking_state.decide_file_action(
        {"status": "ANALYZING", "md5_hash": "m1", "sha256_hash": "s1", "analysis_flags": flags_json,
         "analysis_start_timestamp": "not-a-timestamp", "lock_age_hours": None, "failed_attempts": 0},
        hashes, comp, normalize_comparison_flags, lock_timeout_hours=6.0,
    )
    assert d_bad_ts.needs_analysis is False

    # Stale ANALYZING with max_failed_retries=0 -> mark_stale_as_failed=True and skip
    d_stale0 = tracking_state.decide_file_action(
        {"status": "ANALYZING", "md5_hash": "m1", "sha256_hash": "s1", "analysis_flags": flags_json,
         "analysis_start_timestamp": "2026-11-24 00:00:00", "lock_age_hours": 10.0, "failed_attempts": 0},
        hashes, comp, normalize_comparison_flags, lock_timeout_hours=6.0, max_failed_retries=0,
    )
    assert d_stale0.needs_analysis is False and d_stale0.mark_stale_as_failed is True and d_stale0.next_failed_attempts == 1


# ---------------------------------------------------------------------------
# 3. Pre-upgrade 11-column DB, NTFS Unicode identity, UTC SQL age, chunking
# ---------------------------------------------------------------------------

def test_preupgrade_11col_db_and_mark_failed_guard(tmp_path):
    checker = _load_checker()
    db_path = tmp_path / "analyzed_files.db"
    sample = tmp_path / "sample.dll"
    sample.write_bytes(b"MZ_test_payload")
    canon = tracking_state.resolve_canonical_path(str(sample))
    hashes = checker.calculate_file_hashes(canon)
    comp = AnalysisConfig.comparison_flags_from_cli_args(cli_args.parse_argv([], require_sqlite_db=False))

    conn = _create_preupgrade_11col_db(db_path)
    conn.execute(
        """INSERT INTO analyzed_files
           (file_path, base_dir, file_name, file_extension, md5_hash, sha256_hash,
            analysis_db_path, status, analysis_flags, analysis_start_timestamp, analysis_completion_timestamp)
           VALUES (?, ?, ?, ?, ?, ?, ?, 'COMPLETE', ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)""",
        (canon, str(tmp_path), sample.name, ".dll", hashes["md5"], hashes["sha256"], "legacy_sample.db", json.dumps(comp)),
    )
    conn.commit()
    conn.close()

    # Must NOT raise 'no such column: failed_attempts'
    queued = checker.check_files_for_analysis_detailed(str(db_path), [str(sample)], comp)
    assert queued == []

    # Force reanalyze must return existing_db_path so legacy DB is reused!
    forced = checker.check_files_for_analysis_detailed(str(db_path), [str(sample)], comp, force_reanalyze=True)
    assert len(forced) == 1
    assert forced[0]["existing_db_path"] == "legacy_sample.db"

    # mark_failed_for_run on pre-upgrade DB (no run_id column) must return 0 cleanly
    assert tracking_state.mark_failed_for_run(str(db_path), str(sample), "run-abc") == 0


def test_ntfs_unicode_and_eszett_path_identity(tmp_path):
    f_uni = tmp_path / "Ünï_tëst.dll"
    f_uni.write_bytes(b"MZ1")
    assert tracking_state.resolve_canonical_path(str(tmp_path / "ÜNÏ_TËST.DLL")) == tracking_state.resolve_canonical_path(str(f_uni))

    if os.name == "nt":
        f1 = tmp_path / "straße.dll"
        f2 = tmp_path / "STRASSE.dll"
        f1.write_bytes(b"MZ_es")
        f2.write_bytes(b"MZ_ss")
        assert tracking_state.resolve_canonical_path(str(f1)) != tracking_state.resolve_canonical_path(str(f2))


def test_sqlite_variable_limit_chunking_fails_without_chunking_and_passes_with_fix(tmp_path):
    checker = _load_checker()
    db_path = tmp_path / "chunk_test.db"
    conn = _create_preupgrade_11col_db(db_path)
    tracking_state.ensure_tracking_columns(conn)
    paths = [str(tmp_path / f"bin_{i}.dll") for i in range(120)]
    for p in paths:
        conn.execute(
            "INSERT INTO analyzed_files (file_path, status, analysis_start_timestamp) VALUES (?, 'COMPLETE', CURRENT_TIMESTAMP)",
            (p,),
        )
    conn.commit()

    # Enforce low variable limit (50) so an unchunked 120-param IN query provably fails
    conn.setlimit(sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER, 50)
    with pytest.raises(sqlite3.OperationalError, match="too many SQL variables"):
        ph = ",".join("?" for _ in paths)
        conn.execute(f"SELECT file_path FROM analyzed_files WHERE file_path IN ({ph})", paths).fetchall()

    # Chunked helper derives chunk size from conn.getlimit() and succeeds cleanly
    rows = checker._query_existing_rows(conn, paths)
    assert len(rows) == 120
    # Verify UTC lock_age_hours is near 0 regardless of host timezone
    assert all(r["lock_age_hours"] is not None and abs(r["lock_age_hours"]) < 0.1 for r in rows.values())
    conn.close()


def test_run_id_ownership_prevents_concurrent_clobber(tmp_path):
    db_path = tmp_path / "owner.db"
    sample = tmp_path / "target.dll"
    sample.write_bytes(b"MZ")
    canon = tracking_state.resolve_canonical_path(str(sample))
    conn = _create_preupgrade_11col_db(db_path)
    tracking_state.ensure_tracking_columns(conn)
    conn.execute(
        "INSERT INTO analyzed_files (file_path, status, run_id, failed_attempts, analysis_start_timestamp) "
        "VALUES (?, 'ANALYZING', 'run-new', 0, CURRENT_TIMESTAMP)",
        (canon,),
    )
    conn.commit()
    conn.close()

    # Stale worker with 'run-old' MUST NOT overwrite 'run-new'
    assert tracking_state.mark_failed_for_run(str(db_path), str(sample), "run-old") == 0
    # Owning worker 'run-new' updates status -> FAILED and increments failed_attempts -> 1
    assert tracking_state.mark_failed_for_run(str(db_path), str(sample), "run-new") == 1
    conn = sqlite3.connect(str(db_path))
    row = conn.execute("SELECT status, failed_attempts FROM analyzed_files WHERE file_path = ?", (canon,)).fetchone()
    conn.close()
    assert row == ("FAILED", 1)


def test_pe32_and_pe64_load_config_xfg_offsets_match_pefile():
    """Verify IDB LoadConfig fallback offsets match pefile's IMAGE_LOAD_CONFIG_DIRECTORY formats."""
    deps_dir = pathlib.Path(__file__).resolve().parent.parent / "deep_extract" / "deps"
    sys.path.insert(0, str(deps_dir))
    try:
        import pefile
    finally:
        if sys.path and sys.path[0] == str(deps_dir):
            sys.path.pop(0)

    def _compute_offsets(fmt_list):
        import struct
        off = 0
        out = {}
        for item in fmt_list:
            fmt, name = item.split(",", 1)
            out[name.strip()] = off
            off += struct.calcsize("<" + fmt.strip())
        return out

    pe32_offs = _compute_offsets(pefile.PE.__IMAGE_LOAD_CONFIG_DIRECTORY_format__[1])
    pe64_offs = _compute_offsets(pefile.PE.__IMAGE_LOAD_CONFIG_DIRECTORY64_format__[1])

    pe_meta_src = (pathlib.Path(__file__).resolve().parent.parent / "deep_extract" / "pe_metadata.py").read_text(encoding="utf-8")
    assert pe32_offs["SecurityCookie"] == 0x3C
    assert pe32_offs["GuardCFCheckFunctionPointer"] == 0x48
    assert pe32_offs["GuardCFDispatchFunctionPointer"] == 0x4C
    assert pe32_offs["GuardXFGCheckFunctionPointer"] == 0xAC
    assert pe32_offs["GuardXFGDispatchFunctionPointer"] == 0xB0
    assert pe32_offs["GuardXFGTableDispatchFunctionPointer"] == 0xB4
    assert pe64_offs["SecurityCookie"] == 0x58
    assert pe64_offs["GuardCFCheckFunctionPointer"] == 0x70
    assert pe64_offs["GuardCFDispatchFunctionPointer"] == 0x78
    assert pe64_offs["GuardXFGCheckFunctionPointer"] == 0x118
    assert pe64_offs["GuardXFGDispatchFunctionPointer"] == 0x120
    assert pe64_offs["GuardXFGTableDispatchFunctionPointer"] == 0x128
    assert '"guard_xfg_check_function_pointer": 0xAC' in pe_meta_src
    assert '"guard_xfg_dispatch_function_pointer": 0xB0' in pe_meta_src
    assert '"guard_xfg_table_dispatch_function_pointer": 0xB4' in pe_meta_src
