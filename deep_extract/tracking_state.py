"""
IDA-free shared tracking-database state machine for ``analyzed_files.db``.

Used identically by both ``deep_extract/utils/check_analyzed_files.py``
(PowerShell pre-filter) and ``deep_extract/pe_context_extractor.py``
(``prepare_for_analysis`` / ``_mark_analysis_failed``) so pre-filter and
locker decisions can never drift.
"""

from dataclasses import dataclass
import json
import os
from pathlib import Path
import sqlite3
from typing import Any, Dict, Optional, Tuple


DEFAULT_LOCK_TIMEOUT_HOURS = 6.0
DEFAULT_MAX_FAILED_RETRIES = 1


@dataclass(frozen=True)
class TrackingDecision:
    """Result of evaluating an ``analyzed_files`` row."""
    needs_analysis: bool
    reason: str
    next_failed_attempts: int = 0
    mark_stale_as_failed: bool = False


def resolve_canonical_path(path: str) -> str:
    """Resolve *path* to its canonical on-disk path.

    On Windows, ``Path(path).resolve()`` delegates to ``GetFinalPathNameByHandleW``
    for existing files, returning NTFS's exact canonical casing (honoring the
    volume ``$UpCase`` table without false aliasing such as ``straße`` vs ``STRASSE``).
    """
    return str(Path(path).resolve())


def get_table_columns(conn: sqlite3.Connection, table_name: str = "analyzed_files") -> set:
    """Return the set of column names present on *table_name*."""
    cursor = conn.execute(f"PRAGMA table_info({table_name})")
    return {row[1] for row in cursor.fetchall()}


def ensure_tracking_columns(conn: sqlite3.Connection) -> None:
    """Add ``run_id`` and ``failed_attempts`` columns to ``analyzed_files`` if absent."""
    cols = get_table_columns(conn, "analyzed_files")
    if "run_id" not in cols:
        conn.execute("ALTER TABLE analyzed_files ADD COLUMN run_id TEXT")
    if "failed_attempts" not in cols:
        conn.execute("ALTER TABLE analyzed_files ADD COLUMN failed_attempts INTEGER DEFAULT 0")


def compute_chunk_size(conn: sqlite3.Connection, fallback: int = 500) -> int:
    """Derive a safe SQLite ``IN (?, ...)`` batch size from ``conn.getlimit``."""
    limit_const = getattr(sqlite3, "SQLITE_LIMIT_VARIABLE_NUMBER", None)
    if limit_const is not None and hasattr(conn, "getlimit"):
        try:
            var_limit = int(conn.getlimit(limit_const))
            if var_limit > 0:
                return max(1, min(var_limit // 2, 900))
        except Exception:
            pass
    return fallback


def _flags_match(
    stored_flags_json: Optional[str],
    current_comp_flags: Dict[str, Any],
    normalizer: Any,
) -> Tuple[bool, str]:
    try:
        stored_raw = json.loads(stored_flags_json or "{}")
        if not isinstance(stored_raw, dict):
            return False, "Stored analysis flags are not a JSON object."
        stored_norm = normalizer(stored_raw)
        current_norm = normalizer(current_comp_flags)
        if stored_norm != current_norm:
            return False, "Analysis flags have changed."
        return True, ""
    except (json.JSONDecodeError, TypeError, ValueError):
        return False, "Could not parse stored analysis flags."


def decide_file_action(
    row: Optional[Dict[str, Any]],
    current_hashes: Optional[Dict[str, str]],
    current_comp_flags: Dict[str, Any],
    flags_normalizer: Any,
    force_reanalyze: bool = False,
    lock_timeout_hours: float = DEFAULT_LOCK_TIMEOUT_HOURS,
    max_failed_retries: int = DEFAULT_MAX_FAILED_RETRIES,
) -> TrackingDecision:
    """Pure decision function shared by pre-filter and locker.

    ``row`` keys (when not None):
        status, md5_hash, sha256_hash, analysis_flags,
        analysis_start_timestamp, lock_age_hours (float | None, computed in UTC SQL),
        failed_attempts (int, default 0)
    """
    if force_reanalyze:
        return TrackingDecision(True, "Forcing re-analysis via command-line flag.", next_failed_attempts=0)

    if row is None:
        return TrackingDecision(True, "No previous analysis found.", next_failed_attempts=0)

    status = row.get("status")
    stored_md5 = row.get("md5_hash")
    stored_sha256 = row.get("sha256_hash")
    stored_flags_json = row.get("analysis_flags")
    start_ts = row.get("analysis_start_timestamp")
    lock_age_hours = row.get("lock_age_hours")
    failed_attempts = int(row.get("failed_attempts") or 0)

    hashes_changed = (
        not current_hashes
        or current_hashes.get("md5") != stored_md5
        or current_hashes.get("sha256") != stored_sha256
    )
    flags_ok, flags_reason = _flags_match(stored_flags_json, current_comp_flags, flags_normalizer)
    inputs_changed = hashes_changed or (not flags_ok)
    change_reason = "File hashes have changed." if hashes_changed else flags_reason

    if status == "COMPLETE":
        if inputs_changed:
            return TrackingDecision(True, change_reason, next_failed_attempts=0)
        return TrackingDecision(False, "Analysis is already COMPLETE and up to date.", next_failed_attempts=0)

    if status == "FAILED":
        if inputs_changed:
            return TrackingDecision(
                True,
                f"Previous FAILED row invalidated ({change_reason}); resetting retries.",
                next_failed_attempts=0,
            )
        if failed_attempts <= max_failed_retries:
            return TrackingDecision(
                True,
                f"Retrying FAILED analysis (failed_attempts={failed_attempts} <= max_failed_retries={max_failed_retries}).",
                next_failed_attempts=failed_attempts,
            )
        return TrackingDecision(
            False,
            f"Skipping FAILED analysis: retries exhausted (failed_attempts={failed_attempts} > max_failed_retries={max_failed_retries}).",
            next_failed_attempts=failed_attempts,
        )

    if status == "ANALYZING":
        if start_ts is None or start_ts == "":
            # Incomplete lock without a start timestamp -> stale takeover
            if inputs_changed:
                return TrackingDecision(True, f"ANALYZING without timestamp and {change_reason}", next_failed_attempts=0)
            next_attempts = failed_attempts + 1
            if next_attempts <= max_failed_retries:
                return TrackingDecision(
                    True,
                    f"ANALYZING status without start time (takeover attempt {next_attempts}/{max_failed_retries}).",
                    next_failed_attempts=next_attempts,
                )
            return TrackingDecision(
                False,
                f"ANALYZING without start time exceeded max retries ({next_attempts} > {max_failed_retries}).",
                next_failed_attempts=next_attempts,
                mark_stale_as_failed=True,
            )

        if lock_age_hours is None:
            # Non-null unparseable timestamp -> conservative skip (do not steal potentially live lock)
            return TrackingDecision(
                False,
                f"Unparseable analysis_start_timestamp '{start_ts}'; skipping conservatively.",
                next_failed_attempts=failed_attempts,
            )

        if float(lock_age_hours) <= float(lock_timeout_hours):
            return TrackingDecision(
                False,
                f"Analysis in progress (locked for {float(lock_age_hours):.2f}h <= {float(lock_timeout_hours):.2f}h).",
                next_failed_attempts=failed_attempts,
            )

        # Stale lock (lock_age_hours > lock_timeout_hours)
        if inputs_changed:
            return TrackingDecision(
                True,
                f"Stale lock ({float(lock_age_hours):.2f}h) and {change_reason}",
                next_failed_attempts=0,
            )
        next_attempts = failed_attempts + 1
        if next_attempts <= max_failed_retries:
            return TrackingDecision(
                True,
                f"Stale lock ({float(lock_age_hours):.2f}h > {float(lock_timeout_hours):.2f}h); taking over.",
                next_failed_attempts=next_attempts,
            )
        return TrackingDecision(
            False,
            f"Stale lock ({float(lock_age_hours):.2f}h) exceeded max retries ({next_attempts} > {max_failed_retries}).",
            next_failed_attempts=next_attempts,
            mark_stale_as_failed=True,
        )

    # PENDING or unknown status -> queue cleanly
    return TrackingDecision(True, f"Status '{status}' requires analysis.", next_failed_attempts=0)


def mark_failed_for_run(
    common_db_path: str,
    raw_file_path: str,
    run_id: str,
    timeout_seconds: float = 20.0,
) -> int:
    """Conditionally mark an ``ANALYZING`` row ``FAILED`` iff *run_id* owns the lock.

    Safe against pre-upgrade 11-column ``analyzed_files.db`` schemas (returns 0
    if ``run_id`` column is absent) and resolves *raw_file_path* via
    ``resolve_canonical_path`` so Run-1 raw paths always match ``prepare_for_analysis``.
    """
    if not common_db_path or not os.path.exists(common_db_path) or not run_id:
        return 0
    canonical_path = resolve_canonical_path(raw_file_path) if os.path.exists(raw_file_path) else raw_file_path
    conn = None
    try:
        conn = sqlite3.connect(common_db_path, timeout=timeout_seconds)
        cols = get_table_columns(conn, "analyzed_files")
        if "run_id" not in cols:
            return 0
        if "failed_attempts" in cols:
            cur = conn.execute(
                """
                UPDATE analyzed_files
                SET status = 'FAILED',
                    failed_attempts = COALESCE(failed_attempts, 0) + 1
                WHERE file_path = ? AND status = 'ANALYZING' AND run_id = ?
                """,
                (canonical_path, run_id),
            )
        else:
            cur = conn.execute(
                """
                UPDATE analyzed_files
                SET status = 'FAILED'
                WHERE file_path = ? AND status = 'ANALYZING' AND run_id = ?
                """,
                (canonical_path, run_id),
            )
        conn.commit()
        return int(cur.rowcount or 0)
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass
