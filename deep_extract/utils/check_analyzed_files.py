"""
Standalone pre-filter and tracking-DB utility invoked by ``headless_batch_extractor.ps1``.

Loads ``deep_extract.cli_args``, ``deep_extract.config``, and
``deep_extract.tracking_state`` in an IDA-free isolated package namespace so
the pre-filter and IDA-side ``prepare_for_analysis`` share the exact same
CLI parser, flag normalizer, canonical Win32 path identity, and decision engine.
"""

import argparse
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import sys
import types
from typing import Any, Dict, List, Optional


_DEEP_EXTRACT_DIR = Path(__file__).resolve().parent.parent


def _load_ida_free_module(modname: str, filename: str) -> types.ModuleType:
    """Load an IDA-free submodule without executing ``deep_extract/__init__.py``."""
    if "deep_extract" not in sys.modules:
        pkg = types.ModuleType("deep_extract")
        pkg.__path__ = [str(_DEEP_EXTRACT_DIR)]
        sys.modules["deep_extract"] = pkg
    full_name = f"deep_extract.{modname}"
    if full_name in sys.modules:
        return sys.modules[full_name]
    spec = importlib.util.spec_from_file_location(full_name, str(_DEEP_EXTRACT_DIR / filename))
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not locate {filename} in {_DEEP_EXTRACT_DIR}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[full_name] = mod
    spec.loader.exec_module(mod)
    return mod


_cli_args = _load_ida_free_module("cli_args", "cli_args.py")
_config_mod = _load_ida_free_module("config", "config.py")
_tracking = _load_ida_free_module("tracking_state", "tracking_state.py")


def calculate_file_hashes(file_path: str) -> Optional[Dict[str, str]]:
    """Calculate MD5 and SHA256 hashes of a file."""
    try:
        md5_hash = hashlib.md5()
        sha256_hash = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                md5_hash.update(chunk)
                sha256_hash.update(chunk)
        return {
            "md5": md5_hash.hexdigest(),
            "sha256": sha256_hash.hexdigest(),
        }
    except Exception as e:
        print(f"Error calculating file hashes for {file_path}: {e}", file=sys.stderr)
        return None


def _query_existing_rows(
    conn: sqlite3.Connection,
    canonical_paths: List[str],
) -> Dict[str, Dict[str, Any]]:
    """Query existing ``analyzed_files`` rows in chunks with pre-upgrade column guards."""
    cols = _tracking.get_table_columns(conn, "analyzed_files")
    if not cols:
        return {}

    has_failed_attempts = "failed_attempts" in cols
    has_db_path = "analysis_db_path" in cols
    has_run_id = "run_id" in cols

    sel_failed = "failed_attempts" if has_failed_attempts else "0 AS failed_attempts"
    sel_db_path = "analysis_db_path" if has_db_path else "NULL AS analysis_db_path"
    sel_run_id = "run_id" if has_run_id else "NULL AS run_id"

    chunk_size = _tracking.compute_chunk_size(conn)
    db_results: Dict[str, Dict[str, Any]] = {}

    for i in range(0, len(canonical_paths), chunk_size):
        chunk = canonical_paths[i : i + chunk_size]
        placeholders = ",".join("?" for _ in chunk)
        query = f"""
            SELECT
                file_path,
                status,
                md5_hash,
                sha256_hash,
                analysis_flags,
                analysis_start_timestamp,
                CASE
                    WHEN analysis_start_timestamp IS NULL OR analysis_start_timestamp = '' THEN NULL
                    WHEN julianday(analysis_start_timestamp) IS NULL THEN NULL
                    ELSE (julianday('now') - julianday(analysis_start_timestamp)) * 24.0
                END AS lock_age_hours,
                {sel_failed},
                {sel_db_path},
                {sel_run_id}
            FROM analyzed_files
            WHERE file_path IN ({placeholders})
        """
        cursor = conn.execute(query, chunk)
        for row in cursor.fetchall():
            db_results[row[0]] = {
                "file_path": row[0],
                "status": row[1],
                "md5_hash": row[2],
                "sha256_hash": row[3],
                "analysis_flags": row[4],
                "analysis_start_timestamp": row[5],
                "lock_age_hours": row[6],
                "failed_attempts": int(row[7] or 0),
                "analysis_db_path": row[8],
                "run_id": row[9],
            }
    return db_results


def check_files_for_analysis_detailed(
    common_db_path: str,
    candidate_paths: List[str],
    current_comp_flags: Dict[str, Any],
    force_reanalyze: bool = False,
    lock_timeout_hours: float = _tracking.DEFAULT_LOCK_TIMEOUT_HOURS,
    max_failed_retries: int = _tracking.DEFAULT_MAX_FAILED_RETRIES,
) -> List[Dict[str, Optional[str]]]:
    """Evaluate candidate paths and return queued items with canonical path + existing DB path."""
    if not candidate_paths:
        print("INFO: No candidate files provided for analysis check.", file=sys.stderr)
        return []

    canonical_candidates: List[str] = []
    seen_canon = set()
    for raw_path in candidate_paths:
        if not raw_path or not os.path.exists(raw_path):
            print(f"Warning: Skipping non-existent file path: {raw_path}", file=sys.stderr)
            continue
        canon = _tracking.resolve_canonical_path(raw_path)
        if canon not in seen_canon:
            seen_canon.add(canon)
            canonical_candidates.append(canon)

    if not canonical_candidates:
        print("INFO: No valid candidate files found after path validation.", file=sys.stderr)
        return []

    if not os.path.exists(common_db_path):
        print(
            f"INFO: Analysis database does not exist at '{common_db_path}'. "
            f"All {len(canonical_candidates)} candidate files will be analyzed.",
            file=sys.stderr,
        )
        return [{"file_path": p, "existing_db_path": None} for p in canonical_candidates]

    conn = None
    try:
        conn = sqlite3.connect(common_db_path, timeout=20.0)
        db_results = _query_existing_rows(conn, canonical_candidates)
    finally:
        if conn:
            conn.close()

    queued: List[Dict[str, Optional[str]]] = []
    for canon_path in canonical_candidates:
        row = db_results.get(canon_path)
        existing_db_path = row.get("analysis_db_path") if row else None

        if force_reanalyze:
            decision = _tracking.decide_file_action(
                row=row,
                current_hashes=None,
                current_comp_flags=current_comp_flags,
                flags_normalizer=_config_mod.normalize_comparison_flags,
                force_reanalyze=True,
                lock_timeout_hours=lock_timeout_hours,
                max_failed_retries=max_failed_retries,
            )
        else:
            # Only hash file when row exists and status needs hash verification
            hashes = None
            if row is not None and row.get("status") in ("COMPLETE", "FAILED", "ANALYZING"):
                hashes = calculate_file_hashes(canon_path)
            decision = _tracking.decide_file_action(
                row=row,
                current_hashes=hashes,
                current_comp_flags=current_comp_flags,
                flags_normalizer=_config_mod.normalize_comparison_flags,
                force_reanalyze=False,
                lock_timeout_hours=lock_timeout_hours,
                max_failed_retries=max_failed_retries,
            )

        if decision.needs_analysis:
            queued.append({"file_path": canon_path, "existing_db_path": existing_db_path})
            print(
                f"INFO: Queuing file '{os.path.basename(canon_path)}' for analysis. Reason: {decision.reason}",
                file=sys.stderr,
            )
        else:
            print(
                f"INFO: Skipping file '{os.path.basename(canon_path)}'. Reason: {decision.reason}",
                file=sys.stderr,
            )

    if queued:
        print(
            f"INFO: Analysis check complete. {len(queued)} out of {len(canonical_candidates)} files require analysis.",
            file=sys.stderr,
        )
    else:
        print(
            f"INFO: Analysis check complete. All {len(canonical_candidates)} files are up to date.",
            file=sys.stderr,
        )
    return queued


def check_files_for_analysis(
    common_db_path: str,
    candidate_paths: List[str],
    current_flags_json: str,
    lock_timeout_hours: float = _tracking.DEFAULT_LOCK_TIMEOUT_HOURS,
    max_failed_retries: int = _tracking.DEFAULT_MAX_FAILED_RETRIES,
) -> List[str]:
    """Legacy-compatible wrapper returning a plain list of file paths to process."""
    raw = json.loads(current_flags_json)
    force = bool(raw.get("force_reanalyze", False))
    comp_flags = _config_mod.normalize_comparison_flags(raw)
    items = check_files_for_analysis_detailed(
        common_db_path=common_db_path,
        candidate_paths=candidate_paths,
        current_comp_flags=comp_flags,
        force_reanalyze=force,
        lock_timeout_hours=lock_timeout_hours,
        max_failed_retries=max_failed_retries,
    )
    return [item["file_path"] for item in items]


def _cmd_mark_failed(args: argparse.Namespace) -> int:
    updated = _tracking.mark_failed_for_run(args.db, args.file_path, args.run_id)
    print(json.dumps({"updated": updated}, ensure_ascii=True))
    return 0


def _cmd_check_ownership(args: argparse.Namespace) -> int:
    """Return JSON ``{"owned_complete": bool}`` for run_id before promoting temp IDB."""
    if not os.path.exists(args.db):
        print(json.dumps({"owned_complete": False}, ensure_ascii=True))
        return 0
    canon = _tracking.resolve_canonical_path(args.file_path) if os.path.exists(args.file_path) else args.file_path
    conn = None
    try:
        conn = sqlite3.connect(args.db, timeout=20.0)
        cols = _tracking.get_table_columns(conn, "analyzed_files")
        if "run_id" not in cols:
            print(json.dumps({"owned_complete": False}, ensure_ascii=True))
            return 0
        row = conn.execute(
            "SELECT status, run_id FROM analyzed_files WHERE file_path = ?",
            (canon,),
        ).fetchone()
        owned = bool(row and row[0] == "COMPLETE" and row[1] == args.run_id)
        print(json.dumps({"owned_complete": owned}, ensure_ascii=True))
        return 0
    finally:
        if conn:
            conn.close()


def _main() -> int:
    # Support subcommands for mark-failed / check-ownership cleanly alongside checker mode
    if len(sys.argv) >= 2 and sys.argv[1] == "--mark-failed":
        p = argparse.ArgumentParser()
        p.add_argument("--mark-failed", action="store_true")
        p.add_argument("--db", required=True)
        p.add_argument("--file-path", required=True)
        p.add_argument("--run-id", required=True)
        return _cmd_mark_failed(p.parse_args())

    if len(sys.argv) >= 2 and sys.argv[1] == "--check-ownership":
        p = argparse.ArgumentParser()
        p.add_argument("--check-ownership", action="store_true")
        p.add_argument("--db", required=True)
        p.add_argument("--file-path", required=True)
        p.add_argument("--run-id", required=True)
        return _cmd_check_ownership(p.parse_args())

    # Modern structured CLI mode (UTF-8 temp files; avoids PowerShell 5.1 stdin/stdout encoding bugs)
    if any(arg.startswith("--") for arg in sys.argv[1:]):
        p = argparse.ArgumentParser(description="Pre-filter candidate binaries against analyzed_files.db")
        p.add_argument("--db", required=True, help="Path to analyzed_files.db")
        p.add_argument("--paths-file", required=True, help="UTF-8 file with one candidate path per line")
        p.add_argument("--cli-args-json", required=True, help="UTF-8 JSON array of main.py CLI tokens")
        p.add_argument("--output-json", required=True, help="UTF-8 JSON output file path")
        p.add_argument("--stale-lock-hours", type=float, default=_tracking.DEFAULT_LOCK_TIMEOUT_HOURS)
        p.add_argument("--max-failed-retries", type=int, default=_tracking.DEFAULT_MAX_FAILED_RETRIES)
        ns = p.parse_args()

        with open(ns.paths_file, "r", encoding="utf-8-sig") as pf:
            candidate_paths = [line.strip() for line in pf if line.strip()]

        with open(ns.cli_args_json, "r", encoding="utf-8-sig") as cf:
            cli_tokens = json.load(cf)
        if not isinstance(cli_tokens, list):
            print("ERROR: --cli-args-json must contain a JSON array of CLI tokens.", file=sys.stderr)
            return 2

        parsed_cli = _cli_args.parse_argv([str(t) for t in cli_tokens], require_sqlite_db=False)
        if parsed_cli is None:
            print("ERROR: Failed to parse main.py CLI tokens.", file=sys.stderr)
            return 2

        comp_flags = _config_mod.AnalysisConfig.comparison_flags_from_cli_args(parsed_cli)
        force = bool(parsed_cli.get("force_reanalyze", False))

        items = check_files_for_analysis_detailed(
            common_db_path=ns.db,
            candidate_paths=candidate_paths,
            current_comp_flags=comp_flags,
            force_reanalyze=force,
            lock_timeout_hours=ns.stale_lock_hours,
            max_failed_retries=ns.max_failed_retries,
        )
        with open(ns.output_json, "w", encoding="utf-8") as of:
            json.dump({"queued": items}, of, ensure_ascii=True, indent=2)
        return 0

    # Legacy 2-argument positional mode: <db_path> <flags_base64> (paths on stdin)
    if len(sys.argv) != 3:
        print(
            "Usage: check_analyzed_files.py --db <db> --paths-file <file> --cli-args-json <json> --output-json <out>",
            file=sys.stderr,
        )
        return 2

    db_path = sys.argv[1]
    flags_base64 = sys.argv[2]
    flags_json = base64.b64decode(flags_base64).decode("utf-8")
    candidate_paths = [line.strip() for line in sys.stdin if line.strip()]
    files_to_analyze = check_files_for_analysis(db_path, candidate_paths, flags_json)
    for file_path in files_to_analyze:
        print(file_path)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(_main())
    except Exception as exc:
        print(f"CRITICAL: check_analyzed_files.py failed: {exc}", file=sys.stderr)
        sys.exit(1)
