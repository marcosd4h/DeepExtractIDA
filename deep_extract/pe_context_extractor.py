# Standard library imports
import argparse
import json
import os
import pathlib
import sqlite3
import sys
import time
import traceback
import uuid
from contextlib import contextmanager
from datetime import datetime
from typing import Dict, List, Optional, Any, Set, Tuple

# Third-party imports (IDA Pro)
import ida_auto
import ida_bytes
import ida_funcs
import ida_hexrays
import ida_idaapi
import ida_kernwin
import ida_lines
import ida_loader
import ida_name
import ida_nalt
import ida_pro
import ida_problems
import idautils
import idc

# Local imports - handle both package and standalone execution
# When run via IDA's -S flag, this script runs as __main__ without package context
try:
    from . import cli_args
    from . import constants
    from . import cpp_generator
    from . import asm_generator as _asm_generator_mod
    from . import extractor_core
    from . import ida_compat
    from . import json_safety
    from . import module_profile as _module_profile
    from . import pe_metadata as _pe_metadata_mod
    from . import rtti_inventory as _rtti_inventory
    from . import schema
    from . import stack_analysis as _stack_analysis_mod
    from . import string_analysis as _string_analysis_mod
    from . import tracking_state
    from . import xref_analysis as _xref_analysis_mod
    from .imports_globals_helpers import (
        _norm_import_func_key,
        combine_imports as _combine_imports_impl,
        flatten_imports_rows,
        merge_global_access,
    )
    from .config import AnalysisConfig, normalize_comparison_flags
    from .logging_utils import debug_print, get_log_level
except ImportError:
    # Running as standalone script - add parent directory to path so Python
    # recognizes 'deep_extract' as a proper package with relative imports working
    _script_dir = pathlib.Path(__file__).resolve().parent
    _parent_dir = _script_dir.parent
    if str(_parent_dir) not in sys.path:
        sys.path.insert(0, str(_parent_dir))
    
    # Add bundled dependencies to path
    _deps_dir = _script_dir / "deps"
    if _deps_dir.exists() and str(_deps_dir) not in sys.path:
        sys.path.insert(0, str(_deps_dir))
    
    from deep_extract import cli_args
    from deep_extract import constants
    from deep_extract import cpp_generator
    from deep_extract import asm_generator as _asm_generator_mod
    from deep_extract import extractor_core
    from deep_extract import ida_compat
    from deep_extract import json_safety
    from deep_extract import module_profile as _module_profile
    from deep_extract import pe_metadata as _pe_metadata_mod
    from deep_extract import rtti_inventory as _rtti_inventory
    from deep_extract import schema
    from deep_extract import stack_analysis as _stack_analysis_mod
    from deep_extract import string_analysis as _string_analysis_mod
    from deep_extract import tracking_state
    from deep_extract import xref_analysis as _xref_analysis_mod
    from deep_extract.imports_globals_helpers import (
        _norm_import_func_key,
        combine_imports as _combine_imports_impl,
        flatten_imports_rows,
        merge_global_access,
    )
    from deep_extract.config import AnalysisConfig, normalize_comparison_flags
    from deep_extract.logging_utils import debug_print, get_log_level

# Default SQLite PRAGMA settings for database connections
# Canonical definitions live in db_connection.py; these are thin aliases.
from .db_connection import (
    DEFAULT_SQLITE_PRAGMAS as _DEFAULT_SQLITE_PRAGMAS,
    normalize_sqlite_pragmas as _normalize_sqlite_pragmas,
    apply_sqlite_pragmas as _apply_sqlite_pragmas,
    connect_sqlite as _connect_sqlite,
)


# =============================================================================
# Pipeline Timing and Progress Tracking
# =============================================================================

def _format_duration(seconds: float) -> str:
    """Format a duration in seconds to a human-readable string.
    
    Examples:
        _format_duration(65.5) -> "1m 5s"
        _format_duration(3725) -> "1h 2m 5s"
        _format_duration(0.5) -> "0.5s"
    """
    if seconds < 60:
        return f"{seconds:.1f}s" if seconds < 10 else f"{int(seconds)}s"
    
    minutes, secs = divmod(int(seconds), 60)
    if minutes < 60:
        return f"{minutes}m {secs}s"
    
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes}m {secs}s"


class PipelineTimer:
    """Tracks timing for analysis pipeline phases.
    
    Usage:
        timer = PipelineTimer()
        timer.start_phase("import_extraction")
        # ... do work ...
        timer.end_phase("import_extraction")
        timer.print_summary("myfile.dll", functions_count=1234)
    """
    
    def __init__(self):
        self.phase_start_times: Dict[str, float] = {}
        self.phase_durations: Dict[str, float] = {}
        self.overall_start_time: float = time.time()
        self.functions_processed: int = 0
        self.cpp_files_generated: int = 0
    
    def start_phase(self, phase_name: str) -> None:
        """Start timing a phase."""
        self.phase_start_times[phase_name] = time.time()
    
    def end_phase(self, phase_name: str, log_message: Optional[str] = None) -> float:
        """End timing a phase and optionally log a message.
        
        Returns:
            Duration of the phase in seconds.
        """
        if phase_name not in self.phase_start_times:
            return 0.0
        
        duration = time.time() - self.phase_start_times[phase_name]
        self.phase_durations[phase_name] = duration
        
        if log_message:
            debug_print(f"[PHASE] {log_message} ({_format_duration(duration)})")
        
        return duration
    
    def get_phase_duration(self, phase_name: str) -> float:
        """Get the duration of a completed phase."""
        return self.phase_durations.get(phase_name, 0.0)
    
    def get_total_duration(self) -> float:
        """Get total elapsed time since timer creation."""
        return time.time() - self.overall_start_time
    
    def print_summary(self, file_name: str) -> None:
        """Print a comprehensive timing summary."""
        total_duration = self.get_total_duration()
        
        debug_print("=" * 80)
        debug_print(f"Analysis Summary for {file_name}")
        debug_print("=" * 80)
        
        # Phase breakdown
        if self.phase_durations:
            debug_print("Phase Timing Breakdown:")
            for phase_name, duration in self.phase_durations.items():
                percentage = (duration / total_duration * 100) if total_duration > 0 else 0
                formatted_name = phase_name.replace("_", " ").title()
                debug_print(f"  {formatted_name:30s} {_format_duration(duration):>10s} ({percentage:5.1f}%)")
        
        debug_print("-" * 80)
        debug_print(f"  {'Total Duration':30s} {_format_duration(total_duration):>10s}")
        
        # Function statistics
        if self.functions_processed > 0:
            debug_print("")
            debug_print("Processing Statistics:")
            debug_print(f"  Functions processed:     {self.functions_processed:,}")
            
            # Calculate throughput from function extraction phase
            func_extraction_time = self.phase_durations.get("function_extraction", total_duration)
            if func_extraction_time > 0:
                throughput = self.functions_processed / func_extraction_time
                debug_print(f"  Throughput:              {throughput:.1f} functions/sec")
            
            if self.cpp_files_generated > 0:
                debug_print(f"  C++ files generated:     {self.cpp_files_generated:,}")
        
        debug_print("=" * 80)


class ProgressTracker:
    """Tracks progress for batch processing with ETA calculation."""
    
    def __init__(self, total_items: int, phase_name: str = "Processing"):
        self.total_items = total_items
        self.phase_name = phase_name
        self.processed_items = 0
        self.start_time = time.time()
        self.last_report_time = 0.0
        self.report_interval = 5.0  # Minimum seconds between progress reports
    
    def update(self, items_processed: int) -> None:
        """Update the count of processed items."""
        self.processed_items = items_processed
    
    def increment(self, count: int = 1) -> None:
        """Increment the processed count."""
        self.processed_items += count
    
    def get_progress_string(self) -> str:
        """Get a progress string with percentage and ETA.
        
        Returns:
            String like "1,234/5,678 (21.7%) - ETA: 12m 34s"
        """
        if self.total_items == 0:
            return "0/0 (0%)"
        
        percentage = (self.processed_items / self.total_items) * 100
        elapsed = time.time() - self.start_time
        
        # Calculate ETA
        eta_str = ""
        if self.processed_items > 0 and elapsed > 0:
            rate = self.processed_items / elapsed
            remaining_items = self.total_items - self.processed_items
            if rate > 0:
                eta_seconds = remaining_items / rate
                eta_str = f" - ETA: {_format_duration(eta_seconds)}"
        
        return f"{self.processed_items:,}/{self.total_items:,} ({percentage:.1f}%){eta_str}"
    
    def should_report(self) -> bool:
        """Check if enough time has passed to report progress."""
        current_time = time.time()
        if current_time - self.last_report_time >= self.report_interval:
            self.last_report_time = current_time
            return True
        return False
    
    def log_progress(self, batch_num: Optional[int] = None) -> None:
        """Log the current progress if enough time has passed."""
        if not self.should_report():
            return
        
        progress_str = self.get_progress_string()
        if batch_num is not None:
            debug_print(f"Committed batch {batch_num}. Progress: {progress_str}")
        else:
            debug_print(f"Progress: {progress_str}")


def _get_connection(db_path: str, pragmas: Optional[Dict[str, Any]] = None) -> sqlite3.Connection:
    """
    Create a new SQLite connection for the given database path.
    
    SQLite connections are lightweight and creating new connections per-call
    avoids thread-safety issues with connection pooling.
    
    Args:
        db_path: Path to the SQLite database file
        pragmas: Optional dictionary of PRAGMA settings
        
    Returns:
        New SQLite connection object
    """
    return _connect_sqlite(db_path, pragmas=pragmas, check_same_thread=False)


def init_sqlite_db(db_path: str, force_reanalyze: bool = False, pragmas: Optional[Dict[str, Any]] = None) -> bool:
    """
    Initializes the SQLite database for a single binary's analysis results.
    """
    conn = None
    debug_print(f"TRACE - Starting: init_sqlite_db for {db_path}")
    start_time = time.time()
    try:
        conn = _connect_sqlite(db_path, pragmas=pragmas, check_same_thread=False)
        
        # First, check if schema validation is needed (skip for new databases)
        cursor = conn.cursor()
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
        existing_tables = {row[0] for row in cursor.fetchall()}
        is_new_database = len(existing_tables) == 0
        
        if not is_new_database and not force_reanalyze:
            # Validate existing schema before proceeding
            schema_valid, schema_message = schema.check_and_validate_schema(db_path, force_reanalyze, pragmas=pragmas)
            if not schema_valid:
                debug_print(f"ERROR - Schema validation failed: {schema_message}")
                conn.close()
                return False
            debug_print(schema_message)
        
        with conn:
            if force_reanalyze:
                debug_print("Force re-analyze is on: Dropping old tables to ensure fresh schema.")
                conn.execute('DROP TABLE IF EXISTS functions')
                conn.execute('DROP TABLE IF EXISTS file_info')
                conn.execute('DROP TABLE IF EXISTS schema_version')
                conn.execute('DROP TABLE IF EXISTS function_xrefs')
                conn.execute('DROP TABLE IF EXISTS imports')
                conn.execute('DROP TABLE IF EXISTS globals')
                conn.execute('DROP TABLE IF EXISTS segments')

            # Create schema_version table first
            conn.execute('''
                CREATE TABLE IF NOT EXISTS schema_version (
                    version INTEGER PRIMARY KEY,
                    description TEXT NOT NULL,
                    applied_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    migration_notes TEXT
                )
            ''')
            
            # Initialize schema version
            if not schema.initialize_schema_version(conn, schema.CURRENT_SCHEMA_VERSION, 
                                                   schema.SCHEMA_VERSION_DESCRIPTION):
                debug_print("ERROR - Failed to initialize schema version")
                return False
            
            # Create file_info table to store file metadata once
            conn.execute('''
                CREATE TABLE IF NOT EXISTS file_info (
                    file_path TEXT NOT NULL,
                    base_dir TEXT NOT NULL,
                    file_name TEXT NOT NULL,
                    file_extension TEXT,
                    file_size_bytes BIGINT,
                    md5_hash TEXT,
                    sha256_hash TEXT,
                    imports TEXT,
                    exports TEXT,
                    entry_point JSON,
                    file_version TEXT,
                    product_version TEXT,
                    company_name TEXT,
                    file_description TEXT,
                    internal_name TEXT,
                    original_filename TEXT,
                    legal_copyright TEXT,
                    product_name TEXT,
                    time_date_stamp_str TEXT,
                    file_modified_date_str TEXT,
                    sections TEXT,
                    pdb_path TEXT,
                    rich_header TEXT,
                    tls_callbacks TEXT,
                    is_net_assembly BOOLEAN,
                    clr_metadata TEXT,
                    idb_cache_path TEXT,
                    dll_characteristics TEXT,
                    security_features TEXT,
                    exception_info TEXT,
                    load_config TEXT,
                    pe_image_base INTEGER,
                    ida_image_base INTEGER,
                    pe_header_blob BLOB,
                    data_directories TEXT,
                    tls_directory TEXT,
                    analysis_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY (file_path)
                )
            ''')
            
            # Create functions table without duplicated file info
            conn.execute('''
                CREATE TABLE IF NOT EXISTS functions (
                    function_id INTEGER PRIMARY KEY,
                    function_address INTEGER,
                    function_end_address INTEGER,
                    function_size INTEGER,
                    function_flags INTEGER,
                    function_signature TEXT NOT NULL,
                    function_signature_extended TEXT,
                    mangled_name TEXT NOT NULL,
                    function_name TEXT NOT NULL,
                    assembly_code TEXT,
                    decompiled_code TEXT,
                    inbound_xrefs TEXT,
                    outbound_xrefs TEXT,
                    simple_inbound_xrefs TEXT,
                    simple_outbound_xrefs TEXT,
                    vtable_contexts TEXT,
                    global_var_accesses TEXT,
                    dangerous_api_calls TEXT,
                    string_literals TEXT,
                    stack_frame TEXT,
                    loop_analysis TEXT,
                    analysis_errors TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Create indices for common queries (drop conflicting legacy ones first)
            conn.execute('DROP INDEX IF EXISTS idx_functions_name')
            conn.execute('DROP INDEX IF EXISTS idx_functions_signature')

            # Case-insensitive function lookups and sorting
            conn.execute('CREATE INDEX IF NOT EXISTS idx_functions_name ON functions(function_name COLLATE NOCASE)')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_functions_mangled ON functions(mangled_name COLLATE NOCASE)')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_functions_signature ON functions(function_signature COLLATE NOCASE)')

            # Case-insensitive lookups on file_info
            conn.execute('CREATE INDEX IF NOT EXISTS idx_file_info_lower_name ON file_info(LOWER(file_name))')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_file_info_lower_ext ON file_info(LOWER(file_extension))')

            # Normalized cross-reference table for efficient graph queries
            conn.execute('''
                CREATE TABLE IF NOT EXISTS function_xrefs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source_id INTEGER,
                    target_id INTEGER,
                    target_name TEXT NOT NULL,
                    target_module TEXT,
                    function_type INTEGER DEFAULT 0,
                    xref_type TEXT,
                    direction TEXT NOT NULL,
                    UNIQUE(source_id, target_id, target_name, target_module, xref_type, direction)
                )
            ''')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_fxrefs_source ON function_xrefs(source_id)')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_fxrefs_target ON function_xrefs(target_id)')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_fxrefs_target_name ON function_xrefs(target_name COLLATE NOCASE)')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_fxrefs_direction ON function_xrefs(direction)')

            # Structured import table (queryable complement to file_info.imports JSON blob)
            conn.execute('''
                CREATE TABLE IF NOT EXISTS imports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    module_name TEXT,
                    raw_module_name TEXT,
                    is_api_set BOOLEAN,
                    is_delay_loaded BOOLEAN,
                    function_name TEXT,
                    mangled_name TEXT,
                    ordinal INTEGER,
                    iat_ea INTEGER,
                    function_signature_extended TEXT,
                    UNIQUE(module_name, mangled_name, iat_ea)
                )
            ''')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_imports_func_name ON imports(function_name COLLATE NOCASE)')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_imports_module ON imports(module_name COLLATE NOCASE)')

            # Structured module-level globals table (queryable complement to per-function global_var_accesses JSON)
            conn.execute('''
                CREATE TABLE IF NOT EXISTS globals (
                    ea INTEGER PRIMARY KEY,
                    name TEXT,
                    size INTEGER,
                    section TEXT,
                    writable BOOLEAN,
                    access_types TEXT
                )
            ''')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_globals_name ON globals(name COLLATE NOCASE)')

            # Self-contained compressed loaded segment blobs (schema v4)
            conn.execute('''
                CREATE TABLE IF NOT EXISTS segments (
                    seg_index INTEGER PRIMARY KEY,
                    name TEXT NOT NULL,
                    start_ea INTEGER NOT NULL,
                    end_ea INTEGER NOT NULL,
                    virtual_size INTEGER NOT NULL,
                    perm INTEGER NOT NULL,
                    seg_type INTEGER NOT NULL,
                    compression TEXT NOT NULL DEFAULT 'zlib',
                    data_blob BLOB NOT NULL
                )
            ''')

        duration = time.time() - start_time
        debug_print(f"TRACE - Finished: init_sqlite_db. Duration: {duration:.4f}s")
        return True
        
    except Exception as e:
        debug_print(f"ERROR - Error initializing database: {str(e)}")
        return False
    finally:
        if conn:
            conn.close()

def combine_imports(
    regular_imports: list,
    delay_load_imports: list,
    delay_import_addresses: Optional[Set[int]] = None,
) -> list:
    """Combine regular (IDA) and delay-load (pefile) imports without duplicating `.didat` entries.

    Delegates to :func:`deep_extract.imports_globals_helpers.combine_imports`
    so the merge logic (exact-EA match first, ordinal/raw_module_name backfill,
    preserving distinct `.didat` slot EAs) is unit-testable outside IDA.
    """
    return _combine_imports_impl(
        regular_imports,
        delay_load_imports,
        delay_import_addresses=delay_import_addresses,
    )

@contextmanager
def get_db_connection(db_path, max_retries=720, retry_delay=5, pragmas: Optional[Dict[str, Any]] = None):
    """
    A context manager to safely connect to a SQLite database with retries.
    
    Creates a new connection for each call to avoid thread-safety issues.
    SQLite connections are lightweight and creating them per-call is the
    recommended approach for concurrent scenarios.
    
    Args:
        db_path: Path to the SQLite database file
        pragmas: Optional dictionary of PRAGMA settings
        max_retries: Maximum number of retry attempts for locked database
        retry_delay: Delay in seconds between retry attempts
        
    Yields:
        SQLite connection object
    """
    conn = None
    attempt = 0
    last_error = None
    start_time = time.time()

    while attempt < max_retries:
        try:
            conn = _get_connection(db_path, pragmas=pragmas)
            yield conn
            break
        except sqlite3.OperationalError as e:
            if "database is locked" in str(e):
                attempt += 1
                last_error = e
                if attempt < max_retries:
                    elapsed_minutes = (time.time() - start_time) / 60
                    debug_print(f"WARNING - Database locked for {elapsed_minutes:.1f} minutes, retrying in {retry_delay} seconds (attempt {attempt}/{max_retries})")
                    time.sleep(retry_delay)
                    continue
            raise
        except sqlite3.Error as e:
            debug_print(f"ERROR - SQLite error during connection: {str(e)}")
            raise
        finally:
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass  # Ignore errors during cleanup

    if attempt == max_retries:
        total_minutes = (time.time() - start_time) / 60
        debug_print(f"ERROR - Failed to access database after {total_minutes:.1f} minutes of attempts: {str(last_error)}")
        raise last_error

def init_common_db(common_db_path: str, pragmas: Optional[Dict[str, Any]] = None,
                   max_retries: int = 30, retry_delay: float = 2.0) -> bool:
    """Initializes the common database used to track the analysis status of all files.
    
    Uses its own retry loop around the DDL statements to handle concurrent access
    from multiple IDA instances during batch processing.  The previous approach
    relied on ``get_db_connection()``'s ``@contextmanager``-based retry, but that
    mechanism cannot recover from statement-level "database is locked" errors
    (Python's ``@contextmanager`` raises ``RuntimeError`` if the generator tries
    to ``yield`` a second time after catching a thrown exception).
    
    This dedicated retry creates a fresh connection on each attempt so that both
    connection-level and statement-level lock contention are handled correctly.
    
    Args:
        common_db_path: Path to the common tracking database file.
        pragmas: Optional dictionary of PRAGMA settings.
        max_retries: Maximum number of retry attempts (default 30 = ~60 seconds).
        retry_delay: Seconds to sleep between retries (default 2.0).
    """
    debug_print(f"TRACE - Starting: init_common_db for {common_db_path}")
    overall_start = time.time()
    last_error: Optional[Exception] = None

    for attempt in range(1, max_retries + 1):
        conn = None
        try:
            conn = _connect_sqlite(
                common_db_path,
                pragmas=pragmas,
                timeout_seconds=20.0,
                isolation_level="DEFERRED",   # DEFERRED avoids immediate write-lock contention on connect
                check_same_thread=False,
            )
            conn.execute('''
                CREATE TABLE IF NOT EXISTS analyzed_files (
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
                    analysis_completion_timestamp TIMESTAMP,
                    run_id TEXT,
                    failed_attempts INTEGER DEFAULT 0
                )
            ''')
            tracking_state.ensure_tracking_columns(conn)
            conn.execute('CREATE INDEX IF NOT EXISTS idx_files_name ON analyzed_files(file_name)')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_files_hash ON analyzed_files(md5_hash, sha256_hash)')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_an_files_status_lower_name ON analyzed_files(status, LOWER(file_name))')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_an_files_lower_name ON analyzed_files(LOWER(file_name))')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_an_files_lower_ext ON analyzed_files(LOWER(file_extension))')
            conn.commit()

            duration = time.time() - overall_start
            if attempt > 1:
                debug_print(f"TRACE - init_common_db succeeded after {attempt} attempt(s)")
            debug_print(f"TRACE - Finished: init_common_db. Duration: {duration:.4f}s")
            return True

        except sqlite3.OperationalError as e:
            last_error = e
            if "database is locked" in str(e) or "database is busy" in str(e):
                elapsed = time.time() - overall_start
                debug_print(f"WARNING - Common DB locked during init (attempt {attempt}/{max_retries}, "
                           f"elapsed {elapsed:.1f}s). Retrying in {retry_delay}s...")
                time.sleep(retry_delay)
                continue
            # Non-lock OperationalError -- do not retry
            debug_print(f"ERROR - Error initializing common database: {str(e)}")
            return False

        except Exception as e:
            debug_print(f"ERROR - Error initializing common database: {str(e)}")
            return False

        finally:
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass

    # All retries exhausted
    total_seconds = time.time() - overall_start
    debug_print(f"ERROR - Failed to initialize common database after {max_retries} attempts "
               f"({total_seconds:.1f}s): {str(last_error)}")
    return False

def update_common_db(common_db_path: str, file_info: dict, analysis_db_path: str, analysis_flags: dict,
                     pragmas: Optional[Dict[str, Any]] = None,
                     max_retries: int = 30, retry_delay: float = 2.0,
                     run_id: Optional[str] = None) -> bool:
    """Updates the analysis status of a file in the common tracking database to 'COMPLETE'.

    When *run_id* is provided, performs an ownership-guarded update so a late
    worker cannot clobber a newer run's lock or completed row.
    """
    debug_print(f"TRACE - Starting: update_common_db for {file_info.get('file_path')}")
    overall_start = time.time()
    last_error: Optional[Exception] = None
    flags_to_store = {k: v for k, v in analysis_flags.items() if k != "force_reanalyze"}

    for attempt in range(1, max_retries + 1):
        conn = None
        try:
            conn = _connect_sqlite(
                common_db_path,
                pragmas=pragmas,
                timeout_seconds=20.0,
                isolation_level="DEFERRED",
                check_same_thread=False,
            )
            cursor = conn.cursor()
            if run_id:
                cursor.execute('''
                    UPDATE analyzed_files 
                    SET 
                        base_dir = ?, file_name = ?, file_extension = ?,
                        md5_hash = ?, sha256_hash = ?,
                        analysis_db_path = ?, status = ?, analysis_flags = ?,
                        failed_attempts = 0,
                        analysis_completion_timestamp = CURRENT_TIMESTAMP
                    WHERE file_path = ? AND status = 'ANALYZING' AND (run_id = ? OR run_id IS NULL)
                ''', (
                    file_info.get('base_dir'),
                    file_info.get('file_name'),
                    file_info.get('file_extension'),
                    file_info.get('md5_hash'),
                    file_info.get('sha256_hash'),
                    analysis_db_path,
                    'COMPLETE',
                    json.dumps(flags_to_store, sort_keys=True),
                    file_info.get('file_path'),
                    run_id,
                ))
            else:
                cursor.execute('''
                    UPDATE analyzed_files 
                    SET 
                        base_dir = ?, file_name = ?, file_extension = ?,
                        md5_hash = ?, sha256_hash = ?,
                        analysis_db_path = ?, status = ?, analysis_flags = ?,
                        failed_attempts = 0,
                        analysis_completion_timestamp = CURRENT_TIMESTAMP
                    WHERE file_path = ?
                ''', (
                    file_info.get('base_dir'),
                    file_info.get('file_name'),
                    file_info.get('file_extension'),
                    file_info.get('md5_hash'),
                    file_info.get('sha256_hash'),
                    analysis_db_path,
                    'COMPLETE',
                    json.dumps(flags_to_store, sort_keys=True),
                    file_info.get('file_path'),
                ))
            conn.commit()

            duration = time.time() - overall_start
            if attempt > 1:
                debug_print(f"TRACE - update_common_db succeeded after {attempt} attempt(s)")
            debug_print(f"TRACE - Finished: update_common_db. Duration: {duration:.4f}s")
            return True

        except sqlite3.OperationalError as e:
            last_error = e
            if "database is locked" in str(e) or "database is busy" in str(e):
                elapsed = time.time() - overall_start
                debug_print(f"WARNING - Common DB locked during update (attempt {attempt}/{max_retries}, "
                           f"elapsed {elapsed:.1f}s). Retrying in {retry_delay}s...")
                time.sleep(retry_delay)
                continue
            debug_print(f"ERROR - Error updating common database: {str(e)}")
            return False

        except Exception as e:
            debug_print(f"ERROR - Error updating common database: {str(e)}")
            return False

        finally:
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass

    # All retries exhausted
    total_seconds = time.time() - overall_start
    debug_print(f"ERROR - Failed to update common database after {max_retries} attempts "
               f"({total_seconds:.1f}s): {str(last_error)}")
    return False

def _mark_analysis_failed(common_db_path: str, file_path: str,
                          pragmas: Optional[Dict[str, Any]] = None,
                          max_retries: int = 10, retry_delay: float = 2.0,
                          run_id: Optional[str] = None) -> bool:
    """Sets the status of a file to 'FAILED' (and increments ``failed_attempts``)
    iff this worker's *run_id* owns the ``ANALYZING`` lock.
    """
    debug_print(f"TRACE - Starting: _mark_analysis_failed for {file_path}")
    overall_start = time.time()
    last_error: Optional[Exception] = None

    for attempt in range(1, max_retries + 1):
        conn = None
        try:
            conn = _connect_sqlite(
                common_db_path,
                pragmas=pragmas,
                timeout_seconds=20.0,
                isolation_level="DEFERRED",
                check_same_thread=False,
            )
            if run_id:
                conn.execute('''
                    UPDATE analyzed_files
                    SET status = 'FAILED',
                        failed_attempts = COALESCE(failed_attempts, 0) + 1,
                        analysis_completion_timestamp = CURRENT_TIMESTAMP
                    WHERE file_path = ? AND status = 'ANALYZING' AND run_id = ?
                ''', (file_path, run_id))
            else:
                conn.execute('''
                    UPDATE analyzed_files
                    SET status = 'FAILED',
                        failed_attempts = COALESCE(failed_attempts, 0) + 1,
                        analysis_completion_timestamp = CURRENT_TIMESTAMP
                    WHERE file_path = ? AND status = 'ANALYZING'
                ''', (file_path,))
            conn.commit()

            duration = time.time() - overall_start
            debug_print(f"Marked file as FAILED in common DB ({duration:.4f}s)")
            return True

        except sqlite3.OperationalError as e:
            last_error = e
            if "database is locked" in str(e) or "database is busy" in str(e):
                elapsed = time.time() - overall_start
                debug_print(f"WARNING - Common DB locked during _mark_analysis_failed "
                           f"(attempt {attempt}/{max_retries}, elapsed {elapsed:.1f}s). "
                           f"Retrying in {retry_delay}s...")
                time.sleep(retry_delay)
                continue
            debug_print(f"ERROR - Error marking analysis as failed: {str(e)}")
            return False

        except Exception as e:
            debug_print(f"ERROR - Error marking analysis as failed: {str(e)}")
            return False

        finally:
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass

    total_seconds = time.time() - overall_start
    debug_print(f"ERROR - Failed to mark analysis as FAILED after {max_retries} attempts "
               f"({total_seconds:.1f}s): {str(last_error)}")
    return False


def parse_arguments() -> Optional[dict]:
    """
    Parses command-line arguments passed to the IDA script using the shared
    IDA-free parser in ``deep_extract.cli_args``.
    """
    try:
        argv = idc.ARGV[1:] if len(idc.ARGV) > 1 else []
        parsed = cli_args.parse_argv(argv, require_sqlite_db=True)
        if parsed is None:
            extractor_core.debug_print("Argument parsing failed.")
        return parsed
    except Exception as e:
        extractor_core.debug_print(f"ERROR - Argument parsing exception: {str(e)}")
        return None

def validate_arguments(args: Optional[dict]) -> Optional[dict]:
    """Validates the parsed command-line arguments."""
    if not args:
        return None
        
    sqlite_db_dir = os.path.dirname(args['sqlite_db'])
    try:
        if not os.path.exists(sqlite_db_dir):
            debug_print(f"Creating SQLite database directory: {sqlite_db_dir}")
            os.makedirs(sqlite_db_dir, exist_ok=True)
    except (OSError, PermissionError) as e:
        debug_print(f"ERROR - Error creating SQLite database directory '{sqlite_db_dir}': {str(e)}")
        return None
    except Exception as e:
        debug_print(f"ERROR - Unexpected error during argument validation: {str(e)}")
        return None
           
    return args

def prepare_for_analysis(input_file_path, common_db_path, current_args, current_hashes,
                         pragmas: Optional[Dict[str, Any]] = None,
                         max_retries: int = 30, retry_delay: float = 2.0,
                         run_id: Optional[str] = None,
                         lock_timeout_hours: Optional[float] = None,
                         max_failed_retries: Optional[int] = None):
    """Checks if a file needs to be analyzed and atomically claims the lock.

    Uses the shared ``tracking_state.decide_file_action`` state machine with
    SQL UTC lock-age calculation and ``BEGIN IMMEDIATE`` + ``ON CONFLICT(file_path) DO UPDATE``
    so pre-filter and locker never drift and ``run_id``/``failed_attempts`` are preserved.
    """
    debug_print(f"TRACE - Starting: prepare_for_analysis for {input_file_path}")
    overall_start = time.time()
    last_error: Optional[Exception] = None

    effective_run_id = run_id or str(uuid.uuid4())
    effective_lock_timeout = (
        float(lock_timeout_hours)
        if lock_timeout_hours is not None
        else tracking_state.DEFAULT_LOCK_TIMEOUT_HOURS
    )
    effective_max_retries = (
        int(max_failed_retries)
        if max_failed_retries is not None
        else tracking_state.DEFAULT_MAX_FAILED_RETRIES
    )
    force_reanalyze = bool(current_args.get("force_reanalyze", False))
    if force_reanalyze:
        debug_print("Forcing re-analysis as per user request. Will attempt to lock file.")

    stored_flags_dict = {k: v for k, v in current_args.items() if k != "force_reanalyze"}
    current_flags = json.dumps(stored_flags_dict, sort_keys=True)
    current_comp_flags = normalize_comparison_flags(current_args)

    for attempt in range(1, max_retries + 1):
        conn = None
        try:
            conn = _connect_sqlite(
                common_db_path,
                pragmas=pragmas,
                timeout_seconds=20.0,
                isolation_level=None,
                check_same_thread=False,
            )
            cursor = conn.cursor()
            cursor.execute("BEGIN IMMEDIATE")
            tracking_state.ensure_tracking_columns(conn)

            cursor.execute('''
                SELECT
                    status,
                    md5_hash,
                    sha256_hash,
                    analysis_flags,
                    analysis_db_path,
                    analysis_start_timestamp,
                    CASE
                        WHEN analysis_start_timestamp IS NULL OR analysis_start_timestamp = '' THEN NULL
                        WHEN julianday(analysis_start_timestamp) IS NULL THEN NULL
                        ELSE (julianday('now') - julianday(analysis_start_timestamp)) * 24.0
                    END AS lock_age_hours,
                    COALESCE(failed_attempts, 0) AS failed_attempts
                FROM analyzed_files
                WHERE file_path = ?
            ''', (input_file_path,))
            result = cursor.fetchone()

            row_dict = None
            stored_db_path = None
            if result:
                stored_db_path = result[4]
                row_dict = {
                    "status": result[0],
                    "md5_hash": result[1],
                    "sha256_hash": result[2],
                    "analysis_flags": result[3],
                    "analysis_db_path": result[4],
                    "analysis_start_timestamp": result[5],
                    "lock_age_hours": result[6],
                    "failed_attempts": int(result[7] or 0),
                }

            decision = tracking_state.decide_file_action(
                row=row_dict,
                current_hashes=current_hashes,
                current_comp_flags=current_comp_flags,
                flags_normalizer=normalize_comparison_flags,
                force_reanalyze=force_reanalyze,
                lock_timeout_hours=effective_lock_timeout,
                max_failed_retries=effective_max_retries,
            )

            if decision.needs_analysis:
                debug_print(f"{decision.reason} Locking file for analysis (run_id={effective_run_id}).")
                cursor.execute('''
                    INSERT INTO analyzed_files (
                        file_path, base_dir, file_name, file_extension,
                        md5_hash, sha256_hash, status, analysis_flags,
                        analysis_db_path, analysis_start_timestamp, analysis_completion_timestamp,
                        run_id, failed_attempts
                    ) VALUES (?, ?, ?, ?, ?, ?, 'ANALYZING', ?, ?, CURRENT_TIMESTAMP, NULL, ?, ?)
                    ON CONFLICT(file_path) DO UPDATE SET
                        base_dir = excluded.base_dir,
                        file_name = excluded.file_name,
                        file_extension = excluded.file_extension,
                        md5_hash = excluded.md5_hash,
                        sha256_hash = excluded.sha256_hash,
                        status = 'ANALYZING',
                        analysis_flags = excluded.analysis_flags,
                        analysis_db_path = COALESCE(analyzed_files.analysis_db_path, excluded.analysis_db_path),
                        analysis_start_timestamp = CURRENT_TIMESTAMP,
                        analysis_completion_timestamp = NULL,
                        run_id = excluded.run_id,
                        failed_attempts = excluded.failed_attempts
                ''', (
                    input_file_path,
                    os.path.dirname(input_file_path),
                    os.path.basename(input_file_path),
                    os.path.splitext(input_file_path)[1],
                    current_hashes['md5'],
                    current_hashes['sha256'],
                    current_flags,
                    stored_db_path,
                    effective_run_id,
                    decision.next_failed_attempts,
                ))
                cursor.execute("COMMIT")
                duration = time.time() - overall_start
                if attempt > 1:
                    debug_print(f"TRACE - prepare_for_analysis succeeded after {attempt} attempt(s)")
                debug_print(f"TRACE - Finished: prepare_for_analysis (needed analysis). Duration: {duration:.4f}s")
                return True
            else:
                if decision.mark_stale_as_failed and row_dict is not None:
                    cursor.execute('''
                        UPDATE analyzed_files
                        SET status = 'FAILED',
                            failed_attempts = ?,
                            analysis_completion_timestamp = CURRENT_TIMESTAMP
                        WHERE file_path = ? AND status = 'ANALYZING'
                    ''', (decision.next_failed_attempts, input_file_path))
                    cursor.execute("COMMIT")
                else:
                    cursor.execute("ROLLBACK")
                debug_print(f"{decision.reason} Skipping analysis.")
                duration = time.time() - overall_start
                debug_print(f"TRACE - Finished: prepare_for_analysis (skipped). Duration: {duration:.4f}s")
                return False

        except sqlite3.OperationalError as e:
            last_error = e
            if "database is locked" in str(e) or "database is busy" in str(e):
                elapsed = time.time() - overall_start
                debug_print(f"WARNING - Common DB locked during prepare_for_analysis "
                           f"(attempt {attempt}/{max_retries}, elapsed {elapsed:.1f}s). "
                           f"Retrying in {retry_delay}s...")
                time.sleep(retry_delay)
                continue
            debug_print(f"ERROR - Error during analysis preparation: {str(e)}. Aborting analysis.")
            debug_print(traceback.format_exc())
            return None

        except Exception as e:
            debug_print(f"ERROR - Error during analysis preparation: {str(e)}. Aborting analysis.")
            debug_print(traceback.format_exc())
            return None

        finally:
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass

    # All retries exhausted
    total_seconds = time.time() - overall_start
    debug_print(f"ERROR - Failed to prepare for analysis after {max_retries} attempts "
               f"({total_seconds:.1f}s): {str(last_error)}. Aborting analysis.")
    return None

def _init_profile_stats() -> Dict[str, Any]:
    return {
        "stage_totals": {},
        "stage_counts": {},
        "stage_slowest": {},
        "function_slowest": [],
        "slow_limit": 5,
    }


def _profile_add_stage(profile: Optional[Dict[str, Any]], stage: str, duration: float, ea: Optional[int] = None, name: Optional[str] = None) -> None:
    if not profile or duration is None:
        return
    if duration < 0:
        duration = 0.0
    profile["stage_totals"][stage] = profile["stage_totals"].get(stage, 0.0) + duration
    profile["stage_counts"][stage] = profile["stage_counts"].get(stage, 0) + 1
    if ea is not None and name:
        current = profile["stage_slowest"].get(stage)
        if current is None or duration > current[0]:
            profile["stage_slowest"][stage] = (duration, ea, name)


def _profile_track_slowest(profile: Optional[Dict[str, Any]], duration: float, ea: int, name: str) -> None:
    if not profile or duration is None:
        return
    if duration < 0:
        return
    entries = profile["function_slowest"]
    limit = profile.get("slow_limit", 5)
    item = (duration, ea, name)
    if len(entries) < limit:
        entries.append(item)
        return
    min_idx = min(range(len(entries)), key=lambda i: entries[i][0])
    if duration > entries[min_idx][0]:
        entries[min_idx] = item


class _DecompileTimeoutHook(ida_hexrays.Hexrays_Hooks):
    """Fallback timeout hook for IDA 9.1 - 9.4 (before native ``set_decompiler_timeout``)."""

    def __init__(self, timeout_seconds: float):
        super().__init__()
        self._timeout = timeout_seconds
        self._deadline: float = 0.0
        self._merr_canceled = int(getattr(ida_hexrays, "MERR_CANCELED", -18))

    def _check(self) -> int:
        if time.monotonic() >= self._deadline:
            return self._merr_canceled
        return 0

    def microcode(self, mba):
        return self._check()

    def preoptimized(self, mba):
        return self._check()

    def locopt(self, mba):
        return self._check()

    def glbopt(self, mba):
        return self._check()

    def prealloc(self, mba):
        return self._check()

    def start(self):
        self._deadline = time.monotonic() + self._timeout
        self.hook()

    def stop(self):
        self.unhook()


_HX_BATCH_FLAGS = (
    getattr(ida_hexrays, "DECOMP_NO_WAIT", 0)
    | getattr(ida_hexrays, "DECOMP_NO_CACHE", 0)
    | getattr(ida_hexrays, "DECOMP_GXREFS_NOUPD", 0)
)


def _map_hexrays_failure_to_sentinel(hf: Any) -> Tuple[str, Dict[str, Any]]:
    """Deterministically map ``hexrays_failure_t`` to existing sentinel strings + structured error."""
    code = int(getattr(hf, "code", 0)) if hf is not None else 0
    errea = int(getattr(hf, "errea", ida_idaapi.BADADDR)) if hf is not None else ida_idaapi.BADADDR
    desc = (hf.desc() if hf is not None and hasattr(hf, "desc") else "") or ""

    merr_timeout = getattr(ida_hexrays, "MERR_TIMEOUT", None)
    merr_canceled = getattr(ida_hexrays, "MERR_CANCELED", -18)
    merr_ok = getattr(ida_hexrays, "MERR_OK", 0)

    err_entry: Dict[str, Any] = {
        "stage": "decompile",
        "merr_code": code,
        "errea": f"0x{errea:X}" if errea != ida_idaapi.BADADDR else None,
        "error": desc,
    }
    if code in (merr_timeout, merr_canceled):
        err_entry["reason"] = "timeout"
        return "Decompilation timed out", err_entry
    if code == merr_ok:
        err_entry["reason"] = "returned_none"
        return "Decompiler returned None", err_entry
    return f"Decompilation failed: {desc or f'MERR({code})'}", err_entry


def _decompile_function(func_ea: int, timeout_seconds: Optional[float] = None) -> Tuple[Any, Any]:
    """Call Hex-Rays decompilation on the main thread with structured failure + native timeout.

    Uses ``ida_hexrays.set_decompiler_timeout(ms)`` on IDA 9.5+ (restoring prior
    timeout in ``finally``) and falls back to ``_DecompileTimeoutHook`` on 9.1-9.4.
    Returns ``(cfuncptr_t | None, hexrays_failure_t)``.
    """
    ea = func_ea.start_ea if hasattr(func_ea, "start_ea") else int(func_ea)
    hf = ida_hexrays.hexrays_failure_t()
    if timeout_seconds is not None and timeout_seconds > 0:
        prev_timeout = ida_compat.set_decompiler_timeout_ms(int(timeout_seconds * 1000))
        if prev_timeout is not None:
            try:
                cfunc = ida_compat.decompile_func_ea(ea, hf, _HX_BATCH_FLAGS)
                return cfunc, hf
            finally:
                ida_compat.set_decompiler_timeout_ms(prev_timeout)

        hook = _DecompileTimeoutHook(timeout_seconds)
        hook.start()
        try:
            cfunc = ida_compat.decompile_func_ea(ea, hf, _HX_BATCH_FLAGS)
            return cfunc, hf
        finally:
            hook.stop()

    cfunc = ida_compat.decompile_func_ea(ea, hf, _HX_BATCH_FLAGS)
    return cfunc, hf


def _unwrap_cexpr(e: Any) -> Any:
    while e is not None and e.op in (
        ida_hexrays.cot_cast,
        ida_hexrays.cot_ref,
        ida_hexrays.cot_ptr,
    ):
        e = e.x
    return e


def _extract_hexrays_func_facts(cfunc: Any) -> Dict[str, Any]:
    """Harvest pure-Python facts from *cfunc* BEFORE releasing ``cfuncptr_t``.

    Converts all SWIG objects (``tinfo_t``, ``lvar_t``, ``citem_t``, ``minsn_t``)
    to plain Python primitives so zero type-info references leak past ``decompiler = None``.
    """
    facts: Dict[str, Any] = {
        "print_dcl": "",
        "lvars": [],
        "warnings": [],
        "mcall_by_ea": {},
        "jtbl_by_ea": {},
        "ctree_targets_by_ea": {},
        "unresolved_sources": {},
        "string_literals": set(),
    }
    try:
        dcl = cfunc.print_dcl()
        if dcl:
            facts["print_dcl"] = ida_lines.tag_remove(dcl).strip()
    except Exception:
        pass

    try:
        for w in cfunc.get_warnings():
            facts["warnings"].append({
                "stage": "hexrays_warning",
                "ea": f"0x{int(w.ea):X}" if w.ea != ida_idaapi.BADADDR else None,
                "warning_id": int(w.id),
                "message": str(w.text or ""),
            })
            if len(facts["warnings"]) >= constants.MAX_ANALYSIS_ERRORS:
                break
    except Exception:
        pass

    try:
        stk_delta = int(cfunc.get_stkoff_delta()) if hasattr(cfunc, "get_stkoff_delta") else 0
        for lv in cfunc.get_lvars():
            loc = getattr(lv, "location", None)
            loc_kind = "other"
            stkoff = None
            if loc is not None:
                if hasattr(loc, "is_stkoff") and loc.is_stkoff():
                    loc_kind = "stk"
                    stkoff = int(loc.stkoff()) - stk_delta
                elif hasattr(loc, "is_reg1") and loc.is_reg1():
                    loc_kind = "reg"
                elif hasattr(loc, "is_scattered") and loc.is_scattered():
                    loc_kind = "scattered"
            tif = getattr(lv, "tif", None)
            facts["lvars"].append({
                "name": str(getattr(lv, "name", "") or ""),
                "type": str(tif.dstr() if tif and hasattr(tif, "dstr") else ""),
                "width": int(getattr(lv, "width", 0) or 0),
                "location_kind": loc_kind,
                "stkoff": stkoff,
                "is_arg": bool(getattr(lv, "is_arg_var", False)),
                "is_result": bool(getattr(lv, "is_result_var", False)),
                "is_thisarg": bool(lv.is_thisarg()) if hasattr(lv, "is_thisarg") else False,
                "is_used_byref": bool(lv.is_used_byref()) if hasattr(lv, "is_used_byref") else False,
                "cmt": str(getattr(lv, "cmt", "") or ""),
            })
            if len(facts["lvars"]) >= 256:
                break
    except Exception:
        pass

    # Pass A: Microcode visitor (m_call, m_icall, m_jtbl)
    mba = getattr(cfunc, "mba", None)
    if mba is not None:
        try:
            class _MicroVisitor(ida_hexrays.minsn_visitor_t):
                def visit_minsn(self) -> int:
                    ins = self.curins
                    if ins.ea == ida_idaapi.BADADDR:
                        return 0
                    if ins.opcode == ida_hexrays.m_call:
                        callee = ida_idaapi.BADADDR
                        if ins.l.t == ida_hexrays.mop_v:
                            callee = ins.l.g
                        elif ins.d.t == ida_hexrays.mop_f and ins.d.f is not None:
                            callee = ins.d.f.callee
                        if callee != ida_idaapi.BADADDR:
                            facts["mcall_by_ea"].setdefault(int(ins.ea), set()).add(int(callee))
                    elif ins.opcode == ida_hexrays.m_jtbl:
                        cases_op = ins.r if ins.r.t == ida_hexrays.mop_c else (ins.d if ins.d.t == ida_hexrays.mop_c else None)
                        if cases_op is not None and cases_op.c is not None:
                            tgts = set()
                            for bserial in cases_op.c.targets:
                                blk = mba.get_mblock(bserial)
                                if blk and blk.start != ida_idaapi.BADADDR:
                                    tgts.add(int(blk.start))
                            if tgts:
                                facts["jtbl_by_ea"][int(ins.ea)] = tgts
                    return 0

            mba.for_all_insns(_MicroVisitor())
        except Exception:
            pass

    # Pass B: Ctree visitor (cot_call, cot_str + cot_obj strings, cot_memptr vtables, cot_asg, cit_return)
    try:
        lvars = cfunc.get_lvars()
        arg_pos = {int(v_idx): pos for pos, v_idx in enumerate(getattr(cfunc, "argidx", []))}
        lvar_obj_defs: Dict[int, set] = {}
        lvar_call_defs: Dict[int, int] = {}

        def _collect_obj_leaves(expr: Any, out: set) -> None:
            expr = _unwrap_cexpr(expr)
            if expr is None:
                return
            if expr.op == ida_hexrays.cot_obj and expr.obj_ea != ida_idaapi.BADADDR:
                out.add(int(expr.obj_ea))
            elif expr.op == ida_hexrays.cot_tern:
                _collect_obj_leaves(expr.y, out)
                _collect_obj_leaves(expr.z, out)

        def _maybe_record_str_expr(expr: Any) -> None:
            cur = expr
            while cur is not None and cur.op in (ida_hexrays.cot_cast, ida_hexrays.cot_ref):
                cur = cur.x
            if cur is None:
                return
            if cur.op == ida_hexrays.cot_str:
                s = getattr(cur, "string", "")
                if s and len(s) > 1:
                    facts["string_literals"].add(str(s))
            elif cur.op == ida_hexrays.cot_obj and cur.obj_ea != ida_idaapi.BADADDR:
                obj_ea = int(cur.obj_ea)
                flags = ida_bytes.get_full_flags(obj_ea)
                if ida_bytes.is_strlit(flags):
                    st = ida_nalt.get_str_type(obj_ea)
                    if st == ida_idaapi.BADADDR or st < 0:
                        st = ida_nalt.STRTYPE_C
                    raw_b = ida_bytes.get_strlit_contents(obj_ea, -1, st)
                    if raw_b:
                        dec = extractor_core.safe_decode(raw_b)
                        if dec and len(dec) > 1:
                            facts["string_literals"].add(dec)
                else:
                    s_u16 = _string_analysis_mod.try_decode_ro_utf16_array(obj_ea)
                    if s_u16:
                        facts["string_literals"].add(s_u16)

        class _CtreeVisitor(ida_hexrays.ctree_visitor_t):
            def __init__(self):
                super().__init__(ida_hexrays.CV_FAST)

            def visit_expr(self, expr: Any) -> int:
                if expr.op in (ida_hexrays.cot_str, ida_hexrays.cot_obj):
                    _maybe_record_str_expr(expr)
                    return 0

                if expr.op == ida_hexrays.cot_asg:
                    lhs = _unwrap_cexpr(expr.x)
                    rhs = _unwrap_cexpr(expr.y)
                    if lhs is not None and rhs is not None and lhs.op == ida_hexrays.cot_var:
                        objs = set()
                        _collect_obj_leaves(rhs, objs)
                        if objs:
                            lvar_obj_defs.setdefault(lhs.v.idx, set()).update(objs)
                        elif rhs.op == ida_hexrays.cot_call:
                            cal = _unwrap_cexpr(rhs.x)
                            if cal and cal.op == ida_hexrays.cot_obj:
                                lvar_call_defs[lhs.v.idx] = int(cal.obj_ea)
                    return 0

                if expr.op != ida_hexrays.cot_call:
                    return 0

                if expr.a is not None:
                    for carg in expr.a:
                        _maybe_record_str_expr(carg)

                callee = _unwrap_cexpr(expr.x)
                if callee is None or expr.ea == ida_idaapi.BADADDR:
                    return 0
                call_ea = int(expr.ea)

                if callee.op == ida_hexrays.cot_obj:
                    facts["ctree_targets_by_ea"].setdefault(call_ea, []).append(
                        (int(callee.obj_ea), "hexrays_cot_obj", 90.0)
                    )
                    facts["unresolved_sources"][call_ea] = {
                        "source_type": "global",
                        "global_address": int(callee.obj_ea),
                    }
                elif callee.op == ida_hexrays.cot_tern:
                    objs = set()
                    _collect_obj_leaves(callee, objs)
                    for t_ea in objs:
                        facts["ctree_targets_by_ea"].setdefault(call_ea, []).append(
                            (t_ea, "hexrays_cot_tern", 85.0)
                        )
                elif callee.op == ida_hexrays.cot_idx:
                    base = _unwrap_cexpr(callee.x)
                    if base and base.op == ida_hexrays.cot_obj:
                        facts["unresolved_sources"][call_ea] = {
                            "source_type": "dispatch_table",
                            "table_address": int(base.obj_ea),
                        }
                elif callee.op in (ida_hexrays.cot_memptr, ida_hexrays.cot_memref):
                    if ida_compat.cexpr_is_vftable(callee):
                        slot_off = ida_compat.cexpr_memref_byteoff(callee)
                        facts["unresolved_sources"][call_ea] = {
                            "source_type": "vftable_slot",
                            "slot_byte_offset": slot_off,
                        }
                elif callee.op == ida_hexrays.cot_var:
                    v_idx = callee.v.idx
                    if v_idx in lvar_obj_defs:
                        for t_ea in lvar_obj_defs[v_idx]:
                            facts["ctree_targets_by_ea"].setdefault(call_ea, []).append(
                                (t_ea, "hexrays_lvar_def", 80.0)
                            )
                    elif lvars and v_idx < len(lvars) and lvars[v_idx].is_arg_var and v_idx in arg_pos:
                        facts["unresolved_sources"][call_ea] = {
                            "source_type": "parameter",
                            "parameter_index": arg_pos[v_idx],
                        }
                    elif v_idx in lvar_call_defs:
                        facts["unresolved_sources"][call_ea] = {
                            "source_type": "call_result",
                            "callee_address": lvar_call_defs[v_idx],
                        }
                return 0

        _CtreeVisitor().apply_to(cfunc.body, None)
    except Exception:
        pass

    return facts


def _collect_function_problems(func_ea: int) -> List[Dict[str, Any]]:
    """Collect IDA auto-analysis problem markers inside all chunks of *func_ea*."""
    problems: List[Dict[str, Any]] = []
    try:
        problem_types = (
            (ida_problems.PR_BADSTACK, "PR_BADSTACK"),
            (ida_problems.PR_NOFOP, "PR_NOFOP"),
            (ida_problems.PR_ILLADDR, "PR_ILLADDR"),
        )
        rangeset = ida_compat.get_func_ranges(func_ea)
        for rng in rangeset:
            for p_id, p_name in problem_types:
                pea = ida_problems.get_problem(p_id, rng.start_ea)
                while pea != ida_idaapi.BADADDR and pea < rng.end_ea:
                    problems.append({
                        "stage": "ida_problems",
                        "problem": p_name,
                        "ea": f"0x{int(pea):X}",
                    })
                    if len(problems) >= 20:
                        return problems
                    pea = ida_problems.get_problem(p_id, pea + 1)
    except Exception:
        pass
    return problems


def _process_single_function(
    ea: int,
    string_map: Dict[int, Any],
    has_decompiler: bool,
    options: Dict[str, Any],
    addr_to_id: Dict[int, int],
    import_addresses: Optional[set] = None,
    profile: Optional[Dict[str, Any]] = None,
    decompile_blacklist: Optional[set] = None,
    cfg_map: Optional[Dict[str, set]] = None,
    excluded_eas: Optional[set] = None,
    security_cookie_va: Optional[int] = None,
    cookie_checker_eas: Optional[set] = None,
    rtti_inventory: Any = None,
) -> Optional[Dict[str, Any]]:
    """
    Extracts data for a single function.
    
    :param ea: Effective address of the function.
    :param string_map: Pre-computed string map.
    :param has_decompiler: Whether decompiler is available.
    :param options: Extraction options (flags).
    :param addr_to_id: Map of function addresses to their sequential IDs.
    :param import_addresses: Pre-computed set of import addresses for xref classification.
    :return: Dictionary of extracted data or None on failure.
    """
    try:
        analysis_errors: List[Dict[str, Any]] = []

        func = ida_compat.get_func_info(ea)
        if not func:
            return None

        mangled_name = ida_funcs.get_func_name(ea) or f"sub_{ea:X}"
        demangled_name = ida_name.demangle_name(mangled_name, ida_name.MNG_LONG_FORM) or mangled_name
        
        # Extended signature extraction (Precise Prototypes)
        extended_signature = extractor_core.get_extended_function_signature(ea)

        if func.is_oversized:
            analysis_errors.append({"stage": "ida_analysis", "reason": "oversized_function"})

        # Collect IDA analysis problem markers inside this function's chunks
        analysis_errors.extend(_collect_function_problems(func.start_ea))
        
        # Assembly extraction
        assembly_start = time.perf_counter()
        assembly_lines = []
        for curr_ea in ida_compat.iter_func_items(func.start_ea):
            if len(assembly_lines) >= constants.MAX_ASSEMBLY_LINES:
                break
            disasm = ida_lines.tag_remove(ida_lines.generate_disasm_line(curr_ea))
            if disasm:
                assembly_lines.append(f"0x{curr_ea:X}  {disasm}")
        _profile_add_stage(profile, "assembly", time.perf_counter() - assembly_start, ea, demangled_name)
        
        if len(assembly_lines) >= constants.MAX_ASSEMBLY_LINES:
            extractor_core.debug_print(f"WARNING - Function at 0x{ea:X} truncated (>{constants.MAX_ASSEMBLY_LINES} lines).")
            analysis_errors.append({
                "stage": "assembly",
                "severity": "warning",
                "reason": "max_lines_reached",
                "max_lines": constants.MAX_ASSEMBLY_LINES,
            })

        # Decompilation + Single-Pass Hex-Rays Harvesting
        decompiled_code = ""
        hexrays_facts: Optional[Dict[str, Any]] = None
        if has_decompiler:
            blacklisted = False
            if decompile_blacklist:
                for pattern in decompile_blacklist:
                    if pattern == "*" or pattern in demangled_name:
                        blacklisted = True
                        break
            if blacklisted:
                decompiled_code = "Decompilation skipped (blacklisted)"
                extractor_core.debug_print(
                    f"INFO - Skipping decompilation for blacklisted function {demangled_name} at 0x{ea:X}"
                )
                analysis_errors.append({"stage": "decompile", "reason": "blacklisted"})
            else:
                decompile_start = time.perf_counter()
                decompiler = None
                hf = None
                try:
                    total_func_size = ida_compat.calc_func_size(func.start_ea)
                    if total_func_size > constants.DECOMPILATION_SIZE_WARNING:
                        extractor_core.debug_print(f"WARNING - Large function at 0x{ea:X} ({total_func_size} bytes).")

                    extractor_core.debug_print(f"TRACE - Decompiling {demangled_name} at 0x{ea:X}")
                    decompiler, hf = _decompile_function(func.start_ea, timeout_seconds=constants.DECOMPILATION_TIMEOUT)
                    if decompiler:
                        decompiled_code = str(decompiler)
                        if not decompiled_code or len(decompiled_code.strip()) < constants.DECOMPILATION_MIN_OUTPUT_LENGTH:
                            decompiled_code = "Decompilation produced empty output"
                            extractor_core.debug_print(
                                f"WARNING - Decompilation produced empty output for {demangled_name} at 0x{ea:X}"
                            )
                            analysis_errors.append({"stage": "decompile", "reason": "empty_output"})
                        elif options.get("extract_hexrays_details", True):
                            visit_start = time.perf_counter()
                            hexrays_facts = _extract_hexrays_func_facts(decompiler)
                            _profile_add_stage(profile, "hexrays_visit", time.perf_counter() - visit_start, ea, demangled_name)
                            if hexrays_facts.get("warnings"):
                                analysis_errors.extend(hexrays_facts["warnings"])
                    else:
                        decompiled_code, err_entry = _map_hexrays_failure_to_sentinel(hf)
                        extractor_core.debug_print(
                            f"WARNING - Decompilation did not succeed for {demangled_name} at 0x{ea:X}: {decompiled_code}"
                        )
                        analysis_errors.append(err_entry)
                except ida_hexrays.DecompilationFailure as df_err:
                    fail_obj = getattr(df_err, "failure", None)
                    if fail_obj is None and df_err.args and hasattr(df_err.args[0], "code"):
                        fail_obj = df_err.args[0]
                    if fail_obj is None:
                        fail_obj = hf
                    decompiled_code, err_entry = _map_hexrays_failure_to_sentinel(fail_obj)
                    if err_entry.get("merr_code", 0) == 0 and str(df_err):
                        err_entry["error"] = str(df_err)
                        decompiled_code = f"Decompilation failed: {df_err}"
                    extractor_core.debug_print(
                        f"WARNING - DecompilationFailure for {demangled_name} at 0x{ea:X}: {decompiled_code}"
                    )
                    analysis_errors.append(err_entry)
                except Exception as e:
                    # Never route unexpected Python exceptions through hf.code
                    exc_type = type(e).__name__
                    decompiled_code = f"Decompilation failed: {exc_type}: {e}"
                    extractor_core.debug_print(
                        f"WARNING - Unexpected decompilation exception for {demangled_name} at 0x{ea:X}: {exc_type}: {e}"
                    )
                    analysis_errors.append({
                        "stage": "decompile_exception",
                        "exception_type": exc_type,
                        "error": str(e),
                    })
                finally:
                    # Explicitly release cfuncptr_t after converting all facts to pure Python primitives
                    decompiler = None
                decompile_duration = time.perf_counter() - decompile_start
                if decompile_duration >= constants.DECOMPILATION_TIMEOUT_WARNING:
                    extractor_core.debug_print(
                        f"WARNING - Slow decompilation: {demangled_name} at 0x{ea:X} took {decompile_duration:.1f}s"
                    )
                _profile_add_stage(profile, "decompile", decompile_duration, ea, demangled_name)
        else:
            decompiled_code = "Decompiler not available"

        # Prefer Hex-Rays authoritative print_dcl() when pre-decomp IDA type info was unavailable
        if not extended_signature and hexrays_facts and hexrays_facts.get("print_dcl"):
            extended_signature = hexrays_facts["print_dcl"]
        elif not extended_signature and decompiled_code and '{' in decompiled_code:
            try:
                sig_part = decompiled_code[:decompiled_code.index('{')].rstrip()
                lines = [l for l in sig_part.split('\n') if not l.lstrip().startswith('//')]
                if lines:
                    extended_signature = ' '.join(l.strip() for l in lines if l.strip())
            except Exception:
                pass

        # Cross-references
        xref_start = time.perf_counter()
        try:
            xref_data = _xref_analysis_mod.extract_function_xrefs(
                ea,
                import_addresses=import_addresses,
                hexrays_facts=hexrays_facts,
                cfg_map=cfg_map,
                excluded_eas=excluded_eas,
                use_interprocedural=bool(options.get("use_interprocedural_analysis", True)),
                rtti_inventory=rtti_inventory,
            )
        except Exception as e:
            analysis_errors.append({"stage": "xrefs", "error": str(e)})
            xref_data = {
                "inbound_xrefs": [],
                "outbound_xrefs": [],
                "vtable_contexts": [],
                "global_var_accesses": [],
                "switches": [],
            }
        _profile_add_stage(profile, "xrefs", time.perf_counter() - xref_start, ea, demangled_name)
        
        # Simplify inbound xrefs (Include all refs targeting this function)
        simplify_start = time.perf_counter()
        simple_inbound = []
        for xref in xref_data.get('inbound_xrefs', []):
            source_ea_str = xref.get('source_ea', '0x0')
            try:
                source_ea = int(source_ea_str, 16)
            except (ValueError, TypeError):
                continue
            
            source_func_start = ida_compat.get_func_start(source_ea)
            if source_func_start != ida_idaapi.BADADDR:
                clean_name = extractor_core.get_raw_function_name(source_func_start)
                func_id = addr_to_id.get(source_func_start)
            else:
                clean_name = extractor_core.get_raw_function_name(source_ea)
                func_id = None
            
            simple_inbound.append({
                'function_name': clean_name,
                'function_id': func_id,
                'module_name': constants.resolve_apiset(xref.get('source_module_name', 'internal')),
                'function_type': xref.get('source_function_type', extractor_core.FT_UNK),
                'xref_type': xref.get('xref_type', 'Unknown'),
                'extraction_type': 'script'
            })

        # Simplify outbound xrefs (Include all refs targeting functions, imports, or data)
        simple_outbound = []
        for xref in xref_data.get('outbound_xrefs', []):
            target_ea_str = xref.get('target_ea', '0x0')
            try:
                target_ea = int(target_ea_str, 16)
            except (ValueError, TypeError):
                target_ea = 0
                
            target_func_start = ida_compat.get_func_start(target_ea) if target_ea else ida_idaapi.BADADDR
            
            if target_func_start != ida_idaapi.BADADDR:
                clean_name = extractor_core.get_raw_function_name(target_func_start)
                func_id = addr_to_id.get(target_func_start)
            else:
                clean_name = extractor_core.get_raw_function_name(target_ea) if target_ea else xref.get('function_name', '')
                func_id = None
            
            simple_outbound.append({
                'function_name': clean_name,
                'function_id': func_id,
                'module_name': constants.resolve_apiset(xref.get('module_name', '')),
                'function_type': xref.get('function_type', extractor_core.FT_UNK),
                'xref_type': xref.get('xref_type', 'Unknown'),
                'extraction_type': 'script'
            })
        _profile_add_stage(profile, "xref_simplify", time.perf_counter() - simplify_start, ea, demangled_name)

        # Granular extractions
        loop_analysis = None
        if options.get('analyze_loops') and extractor_core.HAS_LOOP_DETECTOR:
            loop_start = time.perf_counter()
            try:
                loop_analysis = extractor_core.extract_loop_analysis(
                    ea,
                    max_depth=options.get('loop_analysis_max_depth'),
                )
            except Exception as e:
                loop_analysis = None
                analysis_errors.append({"stage": "loop_analysis", "error": str(e)})
            _profile_add_stage(profile, "loop_analysis", time.perf_counter() - loop_start, ea, demangled_name)
        if loop_analysis is None:
            loop_analysis = {"loops": [], "loop_count": 0, "analysis_available": False}
        # Attach intra-function switch structures without polluting function_xrefs
        if xref_data.get("switches"):
            loop_analysis["switches"] = xref_data["switches"]

        global_accesses = None
        if options.get('extract_globals'):
            global_accesses = xref_data.get("global_var_accesses", [])
        if global_accesses is None:
            global_accesses = []

        stack_frame = None
        if options.get('extract_stack_frame'):
            stack_start = time.perf_counter()
            try:
                stack_frame = _stack_analysis_mod.extract_stack_frame_info(
                    ea,
                    security_cookie_va=security_cookie_va,
                    cookie_checker_eas=cookie_checker_eas,
                )
            except Exception as e:
                stack_frame = None
                analysis_errors.append({"stage": "stack_frame", "error": str(e)})
            _profile_add_stage(profile, "stack_frame", time.perf_counter() - stack_start, ea, demangled_name)
        if stack_frame is None:
            stack_frame = {"local_vars_size": None, "args_size": None, "has_canary": None, "analysis_available": False}
        if hexrays_facts and hexrays_facts.get("lvars"):
            stack_frame["hexrays_lvars"] = hexrays_facts["lvars"]

        string_literals = None
        if options.get('extract_strings'):
            strings_start = time.perf_counter()
            merged_strings = set(string_map.get(ea, []))
            if hexrays_facts and hexrays_facts.get("string_literals"):
                merged_strings.update(hexrays_facts["string_literals"])
            string_literals = sorted(merged_strings)
            _profile_add_stage(profile, "string_literals", time.perf_counter() - strings_start, ea, demangled_name)
        if string_literals is None:
            string_literals = []

        dangerous_calls = None
        if options.get('extract_dangerous_apis'):
            dangerous_start = time.perf_counter()
            try:
                dangerous_calls = extractor_core.check_for_dangerous_calls(xref_data["outbound_xrefs"])
                # Validate the JSON string; if malformed, fall back to empty list.
                # Previous code tried json.loads + re-serialize on failure which would
                # itself throw on truly invalid JSON.  Simple fallback is safer.
                if dangerous_calls and not json_safety.validate_json_field(dangerous_calls, "dangerous_api_calls")[0]:
                    debug_print(f"WARNING - Dangerous API calls JSON failed validation for 0x{ea:X}, resetting to empty")
                    dangerous_calls = "[]"
            except Exception as e:
                dangerous_calls = None
                analysis_errors.append({"stage": "dangerous_api_calls", "error": str(e)})
            _profile_add_stage(profile, "dangerous_calls", time.perf_counter() - dangerous_start, ea, demangled_name)
        if dangerous_calls is None:
            dangerous_calls = "[]"

        # Build entry
        return {
            'function_id': addr_to_id.get(ea),
            # Wrap into SQLite signed int64: images loaded above 2^63-1
            # (e.g. hvix64.exe at ImageBase 0xFFFFF80000000000) overflow
            # the signed 64-bit INTEGER domain on INSERT. Two's-complement
            # wrap preserves the exact value (readers recover the unsigned
            # EA with & 0xFFFFFFFFFFFFFFFF). Same pattern as the imports
            # iat_ea and segments start/end_ea rows.
            'function_address': _pe_metadata_mod._to_sqlite_int64(func.start_ea),
            'function_end_address': _pe_metadata_mod._to_sqlite_int64(func.end_ea),
            'function_size': func.end_ea - func.start_ea,
            'function_flags': int(func.flags),
            'function_signature': demangled_name,
            'function_signature_extended': extended_signature,
            'mangled_name': mangled_name,
            'function_name': extractor_core.get_raw_function_name(ea),
            'assembly_code': '\n'.join(assembly_lines),
            'decompiled_code': decompiled_code,
            'inbound_xrefs': json_safety.safe_serialize_xrefs(
                xref_data["inbound_xrefs"], "inbound_xrefs", max_xrefs=options.get('max_xrefs')
            ),
            'outbound_xrefs': json_safety.safe_serialize_xrefs(
                xref_data["outbound_xrefs"], "outbound_xrefs", max_xrefs=options.get('max_xrefs')
            ),
            'simple_inbound_xrefs': json_safety.safe_serialize_xrefs(
                simple_inbound, "simple_inbound_xrefs", max_xrefs=options.get('max_xrefs')
            ),
            'simple_outbound_xrefs': json_safety.safe_serialize_xrefs(
                simple_outbound, "simple_outbound_xrefs", max_xrefs=options.get('max_xrefs')
            ),
            'vtable_contexts': json_safety.safe_serialize_vtable_contexts(xref_data["vtable_contexts"], "vtable_contexts"),
            'global_var_accesses': json_safety.to_json_safe(global_accesses, max_list_items=1000, field_name="global_var_accesses"),
            'loop_analysis': json_safety.safe_serialize_loop_analysis(loop_analysis, "loop_analysis"),
            'stack_frame': json_safety.to_json_safe(stack_frame, field_name="stack_frame"),
            'string_literals': json_safety.safe_serialize_strings(string_literals, "string_literals"),
            'dangerous_api_calls': dangerous_calls,
            'analysis_errors': json_safety.to_json_safe(
                analysis_errors, max_list_items=constants.MAX_ANALYSIS_ERRORS, field_name="analysis_errors"
            ),
            '_raw_simple_inbound': simple_inbound,
            '_raw_simple_outbound': simple_outbound,
            '_raw_global_accesses': global_accesses,
        }

    except Exception as e:
        debug_print(f"ERROR - Processing function 0x{ea:X}: {str(e)}")
        return None


def extract_all_functions(sqlite_db_path, hashes, imports_json, exports_json, entry_points_json, version_info, pe_metadata, advanced_pe_info, runtime_info, file_modified_date_str, idb_cache_path, has_decompiler, db_pragmas: Optional[Dict[str, Any]] = None, **kwargs):
    """
    The main data extraction loop that processes every function in the binary.
    """
    debug_print("TRACE - Starting: extract_all_functions")
    overall_start_time = time.time()
    functions_processed_count = 0
    
    # Map kwargs to options dict
    options = {
        'extract_dangerous_apis': kwargs.get('extract_dangerous_apis', True),
        'extract_strings': kwargs.get('extract_strings', True),
        'extract_stack_frame': kwargs.get('extract_stack_frame', True),
        'extract_globals': kwargs.get('extract_globals', True),
        'analyze_loops': kwargs.get('analyze_loops', True),
        'extract_hexrays_details': kwargs.get('extract_hexrays_details', True),
        'use_interprocedural_analysis': kwargs.get('use_interprocedural_analysis', True),
        'loop_analysis_max_depth': kwargs.get('loop_analysis_max_depth'),
        'max_xrefs': kwargs.get('max_xrefs'),
    }

    profile_enabled = get_log_level() in ("TRACE", "DEBUG")
    profile = _init_profile_stats() if profile_enabled else None
    load_config_ptrs = kwargs.get('load_config_ptrs') or {}
    thunk_depth_opt = kwargs.get('thunk_depth')
    
    try:
        input_file_path = ida_nalt.get_input_file_path()
        try:
            file_size = os.path.getsize(input_file_path)
        except OSError:
            file_size = None
        base_dir = os.path.dirname(input_file_path)
        file_name = os.path.basename(input_file_path)
        _, file_extension = os.path.splitext(file_name)

        # Resolve per-module decompilation blacklist (empty by default)
        decompile_blacklist = constants.DECOMPILATION_BLACKLIST.get(file_name.lower())
        if decompile_blacklist:
            debug_print(f"INFO - Decompilation blacklist active for {file_name}: {len(decompile_blacklist)} pattern(s)")
        
        string_map_start = time.perf_counter()
        string_map = (
            _string_analysis_mod.build_string_map(input_file_sha256=hashes.get('sha256'))
            if options['extract_strings'] else {}
        )
        _profile_add_stage(profile, "build_string_map", time.perf_counter() - string_map_start)
        
        # Enumerate functions once via ida_compat (avoids deprecated idautils.Functions)
        enum_start = time.perf_counter()
        function_addresses = list(ida_compat.iter_functions())
        _profile_add_stage(profile, "enumerate_functions", time.perf_counter() - enum_start)
        num_functions = len(function_addresses)
        
        # Pre-calculate address to ID map for internal cross-references
        addr_map_start = time.perf_counter()
        addr_to_id = {ea: i + 1 for i, ea in enumerate(function_addresses)}
        _profile_add_stage(profile, "build_addr_map", time.perf_counter() - addr_map_start)
        
        # Pre-build import address set once
        import_set_start = time.perf_counter()
        pre_delay_addrs = kwargs.get('delay_import_addresses') or None
        import_addresses = extractor_core.build_import_address_set(pre_delay_addrs)
        _profile_add_stage(profile, "build_import_address_set", time.perf_counter() - import_set_start)

        # Pre-build structural PE LoadConfig CFG/XFG & GS cookie-checker maps once per module
        security_cookie_va = load_config_ptrs.get("security_cookie")
        cookie_checker_eas = _stack_analysis_mod.discover_gs_cookie_checkers(security_cookie_va)
        cfg_map = _xref_analysis_mod.build_cfg_dispatch_map(load_config_ptrs, max_depth=thunk_depth_opt)
        excluded_eas = cfg_map.get("all_slots", set()) | cookie_checker_eas

        # Pre-build lean RTTI / local-type VTable inventory once per module and wire into extraction
        rtti_inv = None
        try:
            rtti_inv = _rtti_inventory.build_rtti_inventory()
        except Exception as rtti_err:
            debug_print(f"TRACE - RTTI inventory build skipped: {rtti_err}")
        
        # Adaptive batch sizing
        if num_functions < constants.SMALL_BINARY_THRESHOLD:
            BATCH_SIZE = constants.BATCH_SIZE_SMALL_BINARY
        elif num_functions < constants.LARGE_BINARY_THRESHOLD:
            BATCH_SIZE = constants.BATCH_SIZE_MEDIUM_BINARY
        else:
            BATCH_SIZE = constants.BATCH_SIZE_LARGE_BINARY
        
        # Initialize progress tracker
        debug_print(f"Queued {num_functions:,} functions for extraction")
        progress = ProgressTracker(num_functions, "Function extraction")
        total_batches = (num_functions + BATCH_SIZE - 1) // BATCH_SIZE  # Ceiling division
        current_batch = 0
        
        with get_db_connection(sqlite_db_path, pragmas=db_pragmas) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()

            # Insert file info
            cursor.execute('''
                INSERT OR REPLACE INTO file_info (
                    file_path, base_dir, file_name, file_extension,
                    file_size_bytes, md5_hash, sha256_hash, imports, exports, entry_point,
                    file_version, product_version, company_name,
                    file_description, internal_name, original_filename, legal_copyright,
                    product_name, time_date_stamp_str, file_modified_date_str,
                    sections, pdb_path, rich_header,
                    tls_callbacks, is_net_assembly, clr_metadata, idb_cache_path,
                    dll_characteristics, security_features, exception_info, load_config,
                    pe_image_base, ida_image_base, pe_header_blob, data_directories,
                    tls_directory, analysis_timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                input_file_path, base_dir, file_name, file_extension,
                file_size,
                hashes['md5'],
                hashes['sha256'],
                imports_json,
                exports_json,
                entry_points_json,
                version_info.get('FileVersion'),
                version_info.get('ProductVersion'),
                version_info.get('CompanyName'),
                version_info.get('FileDescription'),
                version_info.get('InternalName'),
                version_info.get('OriginalFilename'),
                version_info.get('LegalCopyright'),
                version_info.get('ProductName'),
                pe_metadata.get('time_date_stamp_str'),
                file_modified_date_str,
                json_safety.to_json_safe(pe_metadata.get('sections'), max_list_items=200, field_name="sections"),
                pe_metadata.get('pdb_path'),
                json_safety.to_json_safe(advanced_pe_info.get('rich_header'), field_name="rich_header"),
                json_safety.to_json_safe(advanced_pe_info.get('tls_callbacks'), max_list_items=256, field_name="tls_callbacks"),
                runtime_info.get('is_net_assembly'),
                json_safety.to_json_safe(runtime_info.get('clr_metadata'), field_name="clr_metadata"),
                idb_cache_path,
                json_safety.to_json_safe(pe_metadata.get('dll_characteristics'), field_name="dll_characteristics"),
                json_safety.to_json_safe(pe_metadata.get('security_features'), field_name="security_features"),
                json_safety.to_json_safe(pe_metadata.get('exception_info'), field_name="exception_info"),
                json_safety.to_json_safe(pe_metadata.get('load_config'), field_name="load_config"),
                _pe_metadata_mod._to_sqlite_int64(pe_metadata.get('pe_image_base')),
                _pe_metadata_mod._to_sqlite_int64(pe_metadata.get('ida_image_base')),
                pe_metadata.get('pe_header_blob'),
                json_safety.to_json_safe(pe_metadata.get('data_directories'), field_name="data_directories"),
                json_safety.to_json_safe(advanced_pe_info.get('tls_directory'), field_name="tls_directory"),
                datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            ))
            conn.commit()

            # Reanalyze via ida_compat (non-deprecated reanalyze_function_ea on IDA 9.4+)
            debug_print("Reanalyzing all functions...")
            reanalyze_start = time.perf_counter()
            for ea in function_addresses:
                ida_compat.reanalyze_function(ea)
            _profile_add_stage(profile, "reanalyze_functions", time.perf_counter() - reanalyze_start)
            
            # Process functions -- use a single enclosing transaction so that
            # a mid-extraction crash rolls back ALL changes atomically, leaving
            # the old data intact.  Savepoints flush batches to disk without
            # releasing the outer transaction lock.
            extraction_succeeded = False
            cursor.execute('BEGIN IMMEDIATE')
            try:
                cursor.execute('DELETE FROM functions')
                cursor.execute('DELETE FROM function_xrefs')
                cursor.execute('DELETE FROM imports')
                cursor.execute('DELETE FROM globals')
                cursor.execute('DELETE FROM segments')
                # Populate structured imports table (atomic with the rest of extraction).
                try:
                    imports_data = json.loads(imports_json) if imports_json else []
                    imports_rows = [
                        (
                            r[0], r[1], r[2], r[3], r[4], r[5], r[6],
                            _pe_metadata_mod._to_sqlite_int64(r[7]),
                            r[8],
                        )
                        for r in flatten_imports_rows(imports_data)
                    ]
                    if imports_rows:
                        cursor.executemany('''
                            INSERT OR IGNORE INTO imports (
                                module_name, raw_module_name, is_api_set, is_delay_loaded,
                                function_name, mangled_name, ordinal, iat_ea,
                                function_signature_extended
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ''', imports_rows)
                except Exception as imp_err:
                    debug_print(f"WARNING - imports table population failed: {imp_err}")
                # Populate self-contained compressed segments table (schema v4).
                try:
                    segment_rows = _pe_metadata_mod.extract_segments_rows()
                    if segment_rows:
                        cursor.executemany('''
                            INSERT OR REPLACE INTO segments (
                                seg_index, name, start_ea, end_ea, virtual_size,
                                perm, seg_type, compression, data_blob
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ''', segment_rows)
                except Exception as seg_err:
                    debug_print(f"WARNING - segments table population failed: {seg_err}")
                cursor.execute('SAVEPOINT batch_sp')
                batch_count = 0
                global_acc = {}
                
                for idx, ea in enumerate(function_addresses):
                    func_total_start = time.perf_counter()
                    debug_print(f"TRACE - [{idx+1}/{len(function_addresses)}] Processing 0x{ea:X}: {extractor_core.get_raw_function_name(ea)}")
                    func_data = _process_single_function(
                        ea,
                        string_map,
                        has_decompiler,
                        options,
                        addr_to_id,
                        import_addresses=import_addresses,
                        profile=profile,
                        decompile_blacklist=decompile_blacklist,
                        cfg_map=cfg_map,
                        excluded_eas=excluded_eas,
                        security_cookie_va=security_cookie_va,
                        cookie_checker_eas=cookie_checker_eas,
                        rtti_inventory=rtti_inv,
                    )
                    func_total_duration = time.perf_counter() - func_total_start
                    if profile_enabled:
                        func_name = extractor_core.get_raw_function_name(ea)
                        _profile_add_stage(profile, "process_function_total", func_total_duration, ea, func_name)
                        _profile_track_slowest(profile, func_total_duration, ea, func_name)
                    
                    if func_data:
                        # Extract raw xref lists before DB insert (not in functions table schema)
                        raw_inbound = func_data.pop('_raw_simple_inbound', [])
                        raw_outbound = func_data.pop('_raw_simple_outbound', [])
                        raw_global_accesses = func_data.pop('_raw_global_accesses', [])
                        func_id = func_data['function_id']
                        # Accumulate module-level globals (enriched after the loop).
                        if options.get('extract_globals'):
                            merge_global_access(global_acc, raw_global_accesses)

                        insert_start = time.perf_counter()
                        cursor.execute('''
                            INSERT INTO functions (
                                function_id, function_address, function_end_address, function_size, function_flags,
                                function_signature, function_signature_extended, mangled_name, function_name,
                                assembly_code, decompiled_code, inbound_xrefs, outbound_xrefs,
                                simple_inbound_xrefs, simple_outbound_xrefs,
                                vtable_contexts, global_var_accesses, loop_analysis, stack_frame,
                                string_literals, dangerous_api_calls, analysis_errors
                            ) VALUES (
                                :function_id, :function_address, :function_end_address, :function_size, :function_flags,
                                :function_signature, :function_signature_extended, :mangled_name, :function_name,
                                :assembly_code, :decompiled_code, :inbound_xrefs, :outbound_xrefs,
                                :simple_inbound_xrefs, :simple_outbound_xrefs,
                                :vtable_contexts, :global_var_accesses, :loop_analysis, :stack_frame,
                                :string_literals, :dangerous_api_calls, :analysis_errors
                            )
                        ''', func_data)

                        # Populate normalized function_xrefs table
                        for xref in raw_outbound:
                            cursor.execute('''
                                INSERT OR IGNORE INTO function_xrefs (source_id, target_id, target_name, target_module, function_type, xref_type, direction)
                                VALUES (?, ?, ?, ?, ?, ?, 'outbound')
                            ''', (
                                func_id,
                                xref.get('function_id'),
                                xref.get('function_name', ''),
                                xref.get('module_name'),
                                xref.get('function_type', 0),
                                xref.get('xref_type'),
                            ))
                        for xref in raw_inbound:
                            cursor.execute('''
                                INSERT OR IGNORE INTO function_xrefs (source_id, target_id, target_name, target_module, function_type, xref_type, direction)
                                VALUES (?, ?, ?, ?, ?, ?, 'inbound')
                            ''', (
                                xref.get('function_id'),
                                func_id,
                                xref.get('function_name', ''),
                                xref.get('module_name'),
                                xref.get('function_type', 0),
                                xref.get('xref_type'),
                            ))

                        _profile_add_stage(profile, "db_insert", time.perf_counter() - insert_start)
                        functions_processed_count += 1
                        batch_count += 1
                    
                    # Flush batch to disk via savepoint (stays inside outer transaction)
                    if batch_count >= BATCH_SIZE:
                        commit_start = time.perf_counter()
                        cursor.execute('RELEASE SAVEPOINT batch_sp')
                        cursor.execute('SAVEPOINT batch_sp')
                        _profile_add_stage(profile, "db_commit", time.perf_counter() - commit_start)
                        batch_count = 0
                        current_batch += 1
                        progress.update(functions_processed_count)
                        progress.log_progress(batch_num=current_batch)
                
                # Post-decompilation synthetic/decompiler string delta update
                if has_decompiler and options.get('extract_strings'):
                    try:
                        str_deltas = _string_analysis_mod.collect_post_decompile_string_deltas(string_map)
                        if str_deltas:
                            for delta_ea, new_strs in str_deltas.items():
                                fid = addr_to_id.get(delta_ea)
                                if fid is None:
                                    continue
                                row = cursor.execute(
                                    "SELECT string_literals FROM functions WHERE function_id = ?", (fid,)
                                ).fetchone()
                                existing_list = json.loads(row[0]) if (row and row[0]) else []
                                merged_list = sorted(set(existing_list) | set(new_strs))
                                cursor.execute(
                                    "UPDATE functions SET string_literals = ? WHERE function_id = ?",
                                    (json_safety.safe_serialize_strings(merged_list, "string_literals"), fid),
                                )
                    except Exception as delta_err:
                        debug_print(f"WARNING - Post-decompile string delta update failed: {delta_err}")

                # Populate structured globals table (enrich with ida_compat SegInfo + item size).
                if options.get('extract_globals') and global_acc:
                    try:
                        import ida_segment as _ida_segment
                        import ida_bytes as _ida_bytes
                        global_rows = []
                        for ea, info in global_acc.items():
                            seg = ida_compat.get_segment_info(ea)
                            if seg is None:
                                continue
                            writable = bool(seg.perm & _ida_segment.SEGPERM_WRITE)
                            section = seg.name
                            try:
                                size = int(_ida_bytes.get_item_size(ea))
                            except Exception:
                                size = 0
                            global_rows.append((
                                # Wrap into SQLite signed int64 (same pattern as
                                # function_address / segments / imports iat_ea):
                                # globals in images loaded above 2^63-1 overflow
                                # the signed INTEGER domain on INSERT.
                                _pe_metadata_mod._to_sqlite_int64(ea),
                                info.get('name') or f"0x{ea:X}",
                                size,
                                section,
                                writable,
                                ",".join(sorted(info.get('access_types', set()))),
                            ))
                        if global_rows:
                            cursor.executemany('''
                                INSERT OR REPLACE INTO globals (
                                    ea, name, size, section, writable, access_types
                                ) VALUES (?, ?, ?, ?, ?, ?)
                            ''', global_rows)
                    except Exception as glob_err:
                        debug_print(f"WARNING - globals table population failed: {glob_err}")

                final_commit_start = time.perf_counter()
                cursor.execute('COMMIT')
                _profile_add_stage(profile, "db_commit", time.perf_counter() - final_commit_start)
                extraction_succeeded = True

            except Exception as extraction_err:
                debug_print(f"ERROR - Extraction loop failed, rolling back all changes: {extraction_err}")
                try:
                    cursor.execute('ROLLBACK')
                except Exception:
                    pass
                raise

            
        duration = time.time() - overall_start_time
        debug_print(f"TRACE - Finished: extract_all_functions. Duration: {duration:.4f}s")
        if profile_enabled and profile:
            debug_print("TRACE - extract_all_functions profiling summary (per-stage totals):")
            for stage, stage_time in sorted(profile["stage_totals"].items(), key=lambda item: item[1], reverse=True):
                count = profile["stage_counts"].get(stage, 0)
                avg = stage_time / count if count else 0.0
                debug_print(f"TRACE -   {stage}: {stage_time:.2f}s over {count} calls (avg {avg:.4f}s)")
            if profile["function_slowest"]:
                debug_print("TRACE - Slowest functions (overall):")
                for stage_time, ea, name in sorted(profile["function_slowest"], key=lambda item: item[0], reverse=True):
                    debug_print(f"TRACE -   {name} @ 0x{ea:X}: {stage_time:.3f}s")
            if profile["stage_slowest"]:
                debug_print("TRACE - Slowest by stage:")
                for stage, (stage_time, ea, name) in sorted(profile["stage_slowest"].items(), key=lambda item: item[1][0], reverse=True):
                    debug_print(f"TRACE -   {stage}: {name} @ 0x{ea:X} ({stage_time:.3f}s)")
        return True
        
    except Exception as e:
        debug_print(f"ERROR - Error in extract_all_functions: {str(e)}")
        debug_print(traceback.format_exc())
        return False

def handle_database_setup(config: AnalysisConfig) -> Optional[bool]:
    """Initializes databases and checks if analysis should proceed.
    
    Returns:
        True:  Databases initialized and file locked for analysis -- proceed.
        False: File does not need analysis (already analyzed) -- skip gracefully.
        None:  An error occurred during setup -- caller should return failure exit code.
    """
    extractor_core.debug_print(f"TRACE - Starting: handle_database_setup")
    try:
        if not init_common_db(str(config.common_db_path), pragmas=config.get_common_db_pragmas()):
            extractor_core.debug_print("ERROR - Failed to initialize common database. Aborting.")
            return None
        
        if not config.run_id:
            config.run_id = str(uuid.uuid4())

        prepare_result = prepare_for_analysis(
            str(config.input_file_path),
            str(config.common_db_path),
            config.to_dict(),
            config.file_hashes,
            pragmas=config.get_common_db_pragmas(),
            run_id=config.run_id,
            lock_timeout_hours=config.lock_timeout_hours,
            max_failed_retries=config.max_failed_retries,
        )
        if prepare_result is None:
            # Error occurred during preparation
            extractor_core.debug_print("ERROR - Analysis preparation failed. Aborting.")
            return None
        if prepare_result is False:
            # File already analyzed -- not an error, just skip
            extractor_core.debug_print("File does not require analysis. Skipping.")
            return False
        
        if not init_sqlite_db(
            str(config.sqlite_db_path),
            force_reanalyze=config.force_reanalyze,
            pragmas=config.get_sqlite_pragmas(),
        ):
            extractor_core.debug_print("ERROR - Failed to initialize SQLite database")
            return None
        
        return True
    except Exception as e:
        extractor_core.debug_print(f"ERROR - Error in handle_database_setup: {str(e)}")
        return None

def build_file_info_dict(config: AnalysisConfig, pe_data: Dict[str, Any]) -> Dict[str, Any]:
    """Builds the file_info dictionary for database storage."""
    version_info = pe_data.get('version_info', {})
    pe_metadata = pe_data.get('pe_metadata', {})
    advanced_pe_info = pe_data.get('advanced_pe_info', {})
    runtime_info = pe_data.get('runtime_info', {})
    
    try:
        file_size_bytes = os.path.getsize(str(config.input_file_path))
    except OSError:
        file_size_bytes = None
    file_info = {
        'file_path': str(config.input_file_path),
        'base_dir': str(config.input_file_path.parent),
        'file_name': config.input_file_path.name,
        'file_extension': config.input_file_path.suffix,
        'file_size_bytes': file_size_bytes,
        'md5_hash': config.file_hashes.get('md5'),
        'sha256_hash': config.file_hashes.get('sha256'),
        'imports': pe_data.get('imports_json', '[]'),
        'exports': pe_data.get('exports_json', '[]'),
        'entry_point': pe_data.get('entry_points_json', '[]'),
        'sections': json_safety.to_json_safe(pe_metadata.get('sections'), max_list_items=200, field_name="sections"),
        'pdb_path': pe_metadata.get('pdb_path'),
        'rich_header': json_safety.to_json_safe(advanced_pe_info.get('rich_header'), field_name="rich_header"),
        'tls_callbacks': json_safety.to_json_safe(advanced_pe_info.get('tls_callbacks'), max_list_items=256, field_name="tls_callbacks"),
        'is_net_assembly': runtime_info.get('is_net_assembly'),
        'clr_metadata': json_safety.to_json_safe(runtime_info.get('clr_metadata'), field_name="clr_metadata"),
        'time_date_stamp_str': pe_metadata.get('time_date_stamp_str'),
        'file_modified_date_str': pe_data.get('file_modified_date_str'),
        'idb_cache_path': pe_data.get('idb_cache_path')
    }
    file_info.update(version_info)
    return file_info

def handle_database_updates(config: AnalysisConfig, pe_data: Dict[str, Any]) -> bool:
    """Updates the common database with analysis results."""
    try:
        file_info = build_file_info_dict(config, pe_data)
        
        storage_dir = config.common_db_path.parent
        try:
            analysis_db_path_rel = os.path.relpath(
                str(config.sqlite_db_path),
                str(storage_dir)
            ).replace('\\', '/')
        except ValueError:
            analysis_db_path_rel = str(config.sqlite_db_path).replace('\\', '/')
        
        success = update_common_db(
            str(config.common_db_path),
            file_info,
            analysis_db_path_rel,
            config.to_dict(),
            pragmas=config.get_common_db_pragmas(),
            run_id=config.run_id,
        )
        return success
    except Exception as e:
        extractor_core.debug_print(f"ERROR - Error in handle_database_updates: {str(e)}")
        return False

def _resolve_module_name_and_profile_dir(config: AnalysisConfig) -> Tuple[str, pathlib.Path]:
    """Compute the sanitised module name and output directory for the module profile.

    When ``--generate-cpp`` is enabled the profile is co-located with the
    generated C++ files.  Otherwise it is written next to the SQLite database.
    """
    name_without_ext = config.input_file_path.stem
    extension = config.input_file_path.suffix.lstrip('.')

    if extension:
        module_name = cpp_generator.CppGenerator.sanitize_filename(f"{name_without_ext}_{extension}")
    else:
        module_name = cpp_generator.CppGenerator.sanitize_filename(name_without_ext)

    if config.generate_cpp:
        if config.cpp_output_dir:
            base_dir = config.cpp_output_dir
        else:
            base_dir = config.sqlite_db_path.parent / "extracted_raw_code"
        profile_dir = base_dir / module_name
    else:
        profile_dir = config.sqlite_db_path.parent

    return module_name, profile_dir


def generate_output_files(config: AnalysisConfig, sqlite_db_path: str) -> Tuple[int, int, int]:
    """Generates C++ files and documentation."""
    if not config.generate_cpp:
        return (0, 0, 0)
    
    try:
        base_name = config.input_file_path.name
        name_without_ext = config.input_file_path.stem
        extension = config.input_file_path.suffix.lstrip('.')
        
        if extension:
            module_name = cpp_generator.CppGenerator.sanitize_filename(f"{name_without_ext}_{extension}")
        else:
            module_name = cpp_generator.CppGenerator.sanitize_filename(name_without_ext)
        
        # Use custom cpp_output_dir if provided, otherwise default to extracted_raw_code/ next to db
        if config.cpp_output_dir:
            extracted_code_dir = config.cpp_output_dir
        else:
            db_dir = config.sqlite_db_path.parent
            extracted_code_dir = db_dir / "extracted_raw_code"
        module_dir = extracted_code_dir / module_name
        
        generator = cpp_generator.CppGenerator(
            output_dir=pathlib.Path(module_dir),
            module_name=module_name
        )
        
        with get_db_connection(sqlite_db_path, pragmas=config.get_sqlite_pragmas()) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()

            # Stream rows and convert to lightweight dicts immediately so the
            # heavy sqlite3.Row objects (carrying assembly + decompiled text)
            # are released as soon as each row is processed.
            _CPP_COLS = ('function_id', 'function_name', 'function_signature',
                         'function_signature_extended', 'mangled_name',
                         'assembly_code', 'decompiled_code', 'function_flags')
            cursor.execute(f'''
                SELECT function_id, function_name, function_signature,
                       function_signature_extended, mangled_name, assembly_code,
                       decompiled_code, function_flags
                FROM functions
                WHERE {constants.DECOMPILATION_FAILURE_SQL_FILTER}
            ''')
            functions_for_cpp = [dict(zip(_CPP_COLS, row)) for row in cursor]

            _FAIL_COLS = ('function_id', 'function_name', 'mangled_name', 'assembly_code', 'function_flags')
            cursor.execute(f'''
                SELECT function_id, function_name, mangled_name, assembly_code, function_flags
                FROM functions
                WHERE function_name IS NOT NULL
                AND ({constants.DECOMPILATION_FAILURE_SQL_MATCH})
            ''')
            failed_functions_for_index = [dict(zip(_FAIL_COLS, row)) for row in cursor]

            if functions_for_cpp or failed_functions_for_index:
                return generator.generate_cpp_files_with_markdown(
                    functions_for_cpp,
                    sqlite_db_path,
                    failed_functions_for_index
                )
            return (0, 0, 0)
    except Exception as e:
        extractor_core.debug_print(f"ERROR - Failed to generate C++ files: {str(e)}")
        return (0, 0, 0)


def generate_asm_output_files(config: AnalysisConfig, sqlite_db_path: str) -> int:
    """Generate .asm files from function assembly stored in the database.

    Returns the number of .asm files generated.
    """
    if not config.generate_asm:
        return 0

    try:
        name_without_ext = config.input_file_path.stem
        extension = config.input_file_path.suffix.lstrip('.')

        if extension:
            module_name = cpp_generator.CppGenerator.sanitize_filename(f"{name_without_ext}_{extension}")
        else:
            module_name = cpp_generator.CppGenerator.sanitize_filename(name_without_ext)

        if config.asm_output_dir:
            extracted_code_dir = config.asm_output_dir
        elif config.cpp_output_dir:
            extracted_code_dir = config.cpp_output_dir
        else:
            db_dir = config.sqlite_db_path.parent
            extracted_code_dir = db_dir / "extracted_raw_code"
        module_dir = extracted_code_dir / module_name

        generator = _asm_generator_mod.AsmGenerator(
            output_dir=pathlib.Path(module_dir),
            module_name=module_name,
        )

        with get_db_connection(sqlite_db_path, pragmas=config.get_sqlite_pragmas()) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()

            _ASM_COLS = (
                'function_id', 'function_address', 'function_name', 'function_signature',
                'function_signature_extended', 'mangled_name',
                'assembly_code', 'simple_inbound_xrefs', 'simple_outbound_xrefs',
                'string_literals', 'dangerous_api_calls', 'function_flags',
            )
            cursor.execute('''
                SELECT function_id, function_address, function_name, function_signature,
                       function_signature_extended, mangled_name,
                       assembly_code, simple_inbound_xrefs, simple_outbound_xrefs,
                       string_literals, dangerous_api_calls, function_flags
                FROM functions
                WHERE assembly_code IS NOT NULL AND assembly_code != ''
                ORDER BY function_id
            ''')
            all_functions = [dict(zip(_ASM_COLS, row)) for row in cursor]

        if not all_functions:
            debug_print("No functions with assembly found for ASM generation.")
            return 0

        debug_print(f"Generating ASM files for {len(all_functions)} functions...")
        asm_count, asm_index = generator.generate_asm_files(all_functions)

        if asm_index:
            generator.merge_into_function_index(asm_index)

        return asm_count

    except Exception as e:
        extractor_core.debug_print(f"ERROR - Failed to generate ASM files: {str(e)}")
        return 0


def check_dependencies() -> Dict[str, Any]:
    """Checks availability of optional dependencies."""
    capabilities = {
        'pefile': False,
        'hexrays': False,
        'ida_gdl': False,
        'features_available': [],
        'features_disabled': [],
        'warnings': []
    }
    
    if extractor_core.pefile is not None:
        capabilities['pefile'] = True
        capabilities['features_available'].extend([
            'PE metadata extraction', 'Rich header analysis', 'TLS callback detection',
            '.NET assembly detection', 'Delay-load imports'
        ])
    else:
        capabilities['warnings'].append("'pefile' not available")
        capabilities['features_disabled'].extend(['Rich header analysis', 'Delay-load imports'])
    
    try:
        if ida_compat.is_decompiler_usable():
            capabilities['hexrays'] = True
            capabilities['features_available'].append('Hex-Rays decompilation')
        else:
            capabilities['warnings'].append("Hex-Rays decompiler not available")
    except Exception:
        capabilities['warnings'].append("Hex-Rays decompiler not available")
    
    if extractor_core.HAS_LOOP_DETECTOR:
        capabilities['ida_gdl'] = True
        capabilities['features_available'].append('Loop analysis')
    else:
        capabilities['warnings'].append("'ida_gdl' not available")
    
    return capabilities

def run_analysis_pipeline(config: AnalysisConfig) -> int:
    """Orchestrates the complete PE analysis workflow."""
    debug_print("Starting analysis pipeline...")
    
    # Initialize pipeline timer for phase tracking
    timer = PipelineTimer()
    file_name = config.input_file_path.name if config.input_file_path else "unknown"
    
    # Dependency/capability check (do not hard-fail; degrade gracefully where possible).
    caps = check_dependencies()
    for w in caps.get("warnings", []):
        debug_print(f"WARNING - Dependency check: {w}")

    # Track whether we locked the file in the common DB so we can mark it
    # FAILED on any error path instead of leaving a stale ANALYZING lock.
    file_locked_for_analysis = False
    return_code = 1

    try:
        file_hashes = extractor_core.calculate_file_hashes(str(config.input_file_path))
        if not file_hashes:
            file_hashes = {'md5': None, 'sha256': None}
        config.file_hashes = file_hashes
        
        setup_result = handle_database_setup(config)
        if setup_result is None:
            # Genuine error (database locked, init failure, etc.) -- report failure
            debug_print("ERROR - Database setup failed. Exiting with error.")
            return 1
        if setup_result is False:
            # File already analyzed, no work needed -- not an error
            return 0

        # Past this point the file is locked as ANALYZING in the common DB
        file_locked_for_analysis = True
        
        # Track IDA auto-analysis time
        timer.start_phase("ida_auto_analysis")
        ida_auto.auto_wait()
        timer.end_phase("ida_auto_analysis", f"IDA auto-analysis complete")
        
        storage_dir = config.sqlite_db_path.parent
        if config.no_keep_idb:
            idb_cache_path = None
        else:
            raw_idb_path = config.idb_cache_path or ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
            if raw_idb_path:
                try:
                    idb_cache_path = os.path.relpath(raw_idb_path, str(storage_dir)).replace('\\', '/')
                except ValueError:
                    idb_cache_path = str(raw_idb_path).replace('\\', '/')
            else:
                idb_cache_path = None
        config.idb_cache_path = idb_cache_path
        
        try:
            mtime = os.path.getmtime(str(config.input_file_path))
            file_modified_date_str = datetime.fromtimestamp(mtime).strftime('%Y-%m-%d %H:%M:%S')
        except OSError:
            file_modified_date_str = None
        
        has_decompiler = ida_compat.is_decompiler_usable()
        
        # PE extraction (requires pefile + raw binary). Falls back cleanly to IDB / `$ PE header` netnode.
        version_info: Dict[str, Any] = {}
        pe_metadata: Dict[str, Any] = {}
        advanced_pe_info: Dict[str, Any] = {"rich_header": {}, "tls_callbacks": [], "tls_directory": {"present": False}}
        runtime_info: Dict[str, Any] = {}
        delay_import_addresses: set = set()
        load_config_ptrs: Dict[str, Optional[int]] = {}
        pe_header_info: Dict[str, Any] = {}
        tls_directory: Dict[str, Any] = {"present": False}

        # Imports/Exports
        raw_imports_list = []
        has_raw_pe_file = bool(config.input_file_path and os.path.isfile(str(config.input_file_path)))
        if extractor_core.pefile is None or not has_raw_pe_file:
            if extractor_core.pefile is None:
                debug_print("WARNING - 'pefile' not installed; using IDB / '$ PE header' netnode fallback.")
            else:
                debug_print("WARNING - Raw input PE file unavailable on disk; using IDB / '$ PE header' netnode fallback.")
            config.extract_pe_info = False
            config.extract_pe_metadata = False
            config.extract_advanced_pe = False
            config.extract_runtime_info = False
            load_config_ptrs = _pe_metadata_mod.extract_load_config_security_pointers(None)
            raw_imports_list = _pe_metadata_mod.extract_imports(None)
            pe_header_info = _pe_metadata_mod.extract_pe_header_info(None)
            tls_directory = _pe_metadata_mod.extract_tls_directory_metadata(None)
        else:
            pe_object = None
            pe_parse_fallback = False
            try:
                pe_object = extractor_core.pefile.PE(str(config.input_file_path), fast_load=False)
            except (OSError, extractor_core.pefile.PEFormatError) as pe_open_err:
                debug_print(
                    f"WARNING - Input file could not be opened as raw PE ({pe_open_err}); "
                    "falling back to IDB / '$ PE header' netnode extraction."
                )
                pe_parse_fallback = True
            except Exception as e:
                debug_print(f"ERROR - PE parsing failed: {e}")
                return_code = 1
                return return_code

            if pe_parse_fallback or pe_object is None:
                load_config_ptrs = _pe_metadata_mod.extract_load_config_security_pointers(None)
                raw_imports_list = _pe_metadata_mod.extract_imports(None)
                pe_header_info = _pe_metadata_mod.extract_pe_header_info(None)
                tls_directory = _pe_metadata_mod.extract_tls_directory_metadata(None)
            else:
                try:
                    # Always extract LoadConfig security pointers, v4 PE header info, and TLS directory
                    # (decoupled from --no-pe-metadata / --no-advanced-pe)
                    load_config_ptrs = _pe_metadata_mod.extract_load_config_security_pointers(pe_object)
                    raw_imports_list = _pe_metadata_mod.extract_imports(pe_object)
                    pe_header_info = _pe_metadata_mod.extract_pe_header_info(pe_object)
                    tls_directory = _pe_metadata_mod.extract_tls_directory_metadata(pe_object)

                    version_info = extractor_core.extract_version_info(pe_object) if config.extract_pe_info else {}
                    pe_metadata = extractor_core.extract_pe_metadata(pe_object) if config.extract_pe_metadata else {}

                    if config.extract_advanced_pe:
                        advanced_pe_info = extractor_core.extract_advanced_pe_info(pe_object, has_decompiler, config.force_reanalyze)

                    runtime_info = extractor_core.extract_runtime_info(pe_object) if config.extract_runtime_info else {}

                    # Pre-compute delay-load import addresses while PE object is open
                    # to avoid a redundant PE parse in build_import_address_set
                    delay_import_addresses = set()
                    try:
                        if hasattr(pe_object, 'DIRECTORY_ENTRY_DELAY_IMPORT'):
                            ida_base = ida_nalt.get_imagebase()
                            pe_base = pe_object.OPTIONAL_HEADER.ImageBase
                            for dll in pe_object.DIRECTORY_ENTRY_DELAY_IMPORT:
                                for imp in dll.imports:
                                    if imp.address:
                                        ea = (imp.address - pe_base) + ida_base
                                        delay_import_addresses.add(ea)
                    except Exception as e:
                        debug_print(f"WARNING - Failed pre-computing delay-import addresses: {e}")

                except Exception as e:
                    debug_print(f"ERROR - PE parsing failed: {e}")
                    return_code = 1
                    return return_code
                finally:
                    if pe_object is not None:
                        try:
                            pe_object.close()
                        except Exception as e:
                            debug_print(f"WARNING - Failed to close PE object: {e}")

        # Always preserve v4 PE header & static TLS directory metadata on pe_metadata / advanced_pe_info
        for hdr_key in ("pe_image_base", "ida_image_base", "pe_header_blob", "data_directories"):
            if pe_metadata.get(hdr_key) is None and pe_header_info.get(hdr_key) is not None:
                pe_metadata[hdr_key] = pe_header_info.get(hdr_key)
        if not advanced_pe_info.get("tls_directory") or not advanced_pe_info["tls_directory"].get("present"):
            advanced_pe_info["tls_directory"] = tls_directory
            
        # Imports/Exports
        timer.start_phase("import_export_extraction")
        exports_list = extractor_core.extract_exports()
        imports_list = combine_imports(
            raw_imports_list,
            runtime_info.get('delay_load_imports', []),
            delay_import_addresses=delay_import_addresses,
        )
        
        imports_json = json_safety.to_json_safe(imports_list, max_list_items=1000, field_name="imports")
        exports_json = json_safety.to_json_safe(exports_list, max_list_items=5000, field_name="exports")
        
        entry_points = extractor_core.extract_all_entry_points_with_methods()
        entry_points_json = json_safety.to_json_safe(entry_points, max_list_items=100, field_name="entry_points")
        timer.end_phase("import_export_extraction", f"Import/export extraction complete")
        
        # Function Extraction
        timer.start_phase("function_extraction")
        analysis_args = config.get_analysis_args_dict()
        functions_result = extract_all_functions(
            str(config.sqlite_db_path), file_hashes, imports_json, exports_json,
            entry_points_json, version_info, pe_metadata, advanced_pe_info, runtime_info,
            file_modified_date_str, idb_cache_path, has_decompiler,
            db_pragmas=config.get_sqlite_pragmas(),
            delay_import_addresses=delay_import_addresses,
            load_config_ptrs=load_config_ptrs,
            thunk_depth=config.thunk_depth,
            **analysis_args
        )
        
        # Get function count from database for summary
        try:
            with get_db_connection(str(config.sqlite_db_path), pragmas=config.get_sqlite_pragmas()) as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT COUNT(*) FROM functions")
                timer.functions_processed = cursor.fetchone()[0]
        except Exception:
            pass
        
        timer.end_phase("function_extraction", f"Function extraction complete ({timer.functions_processed:,} functions)")
        
        if not functions_result:
            timer.print_summary(file_name)
            return_code = 1
            return return_code
        
        # Module Profile Generation (always runs, independent of --generate-cpp)
        timer.start_phase("module_profile")
        try:
            profile_module_name, profile_dir = _resolve_module_name_and_profile_dir(config)
            _module_profile.generate_module_profile(
                str(config.sqlite_db_path),
                str(profile_dir),
                profile_module_name
            )
        except Exception as e:
            debug_print(f"WARNING - Module profile generation failed: {e}")
        timer.end_phase("module_profile", "Module profile generation complete")
            
        # Output Generation
        if config.generate_cpp:
            timer.start_phase("cpp_generation")
            cpp_result = generate_output_files(config, str(config.sqlite_db_path))
            if cpp_result:
                timer.cpp_files_generated = cpp_result[0]  # cpp_files_generated count
            timer.end_phase("cpp_generation", f"C++ generation complete ({timer.cpp_files_generated:,} files)")

        # ASM Output Generation
        if config.generate_asm:
            timer.start_phase("asm_generation")
            asm_count = generate_asm_output_files(config, str(config.sqlite_db_path))
            timer.end_phase("asm_generation", f"ASM generation complete ({asm_count:,} files)")

        # DB Update
        timer.start_phase("database_finalization")
        pe_data = {
            'version_info': version_info,
            'pe_metadata': pe_metadata,
            'advanced_pe_info': advanced_pe_info,
            'runtime_info': runtime_info,
            'imports_json': imports_json,
            'exports_json': exports_json,
            'entry_points_json': entry_points_json,
            'file_modified_date_str': file_modified_date_str,
            'idb_cache_path': idb_cache_path,
        }
        
        if not handle_database_updates(config, pe_data):
            timer.end_phase("database_finalization")
            timer.print_summary(file_name)
            return_code = 1
            return return_code
        
        timer.end_phase("database_finalization")
        
        # Print final summary
        timer.print_summary(file_name)
            
        return_code = 0
        return return_code
        
    except Exception as e:
        debug_print(f"ERROR - Pipeline failed: {str(e)}")
        debug_print(traceback.format_exc())
        return_code = 1
        return return_code

    finally:
        if file_locked_for_analysis and return_code != 0:
            _mark_analysis_failed(
                str(config.common_db_path),
                str(config.input_file_path),
                pragmas=config.get_common_db_pragmas(),
                run_id=config.run_id,
            )
