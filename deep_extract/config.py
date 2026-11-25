"""
Configuration dataclass for PE binary analysis.

This module defines the AnalysisConfig dataclass that consolidates all configuration
parameters, replacing scattered argument dictionaries and global variables.
"""

from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Optional, Dict, Any, FrozenSet
import json
import os


# Fields on AnalysisConfig that are runtime/derived/output-only and MUST NOT be
# serialized into ``to_dict()`` or ``analyzed_files.analysis_flags``.
NON_SERIALIZED_FIELDS: FrozenSet[str] = frozenset({
    "input_file_path",
    "output_dir",
    "common_db_path",
    "sqlite_pragmas",
    "common_db_pragmas",
    "cpp_output_dir",
    "asm_output_dir",
    "idb_cache_path",
    "file_hashes",
    "no_keep_idb",
    "run_id",
    "lock_timeout_hours",
    "max_failed_retries",
})

# Keys excluded when comparing stored ``analysis_flags`` against the current run
# (per-file paths and operational orchestration knobs).
NON_COMPARISON_FLAG_KEYS: FrozenSet[str] = frozenset({
    "sqlite_db",
    "force_reanalyze",
    "lock_timeout_hours",
    "max_failed_retries",
    "run_id",
    "idb_cache_path",
    "no_keep_idb",
})

# Neutral default values filled in when reading pre-upgrade stored ``analysis_flags``
# rows that predate newer optional flags, so upgrading DeepExtract does not trigger
# an unexpected full-corpus re-analysis unless an option is changed away from default.
DEFAULT_COMPARISON_FLAG_VALUES: Dict[str, Any] = {
    "extract_dangerous_apis": True,
    "extract_strings": True,
    "extract_stack_frame": True,
    "extract_globals": True,
    "analyze_loops": True,
    "extract_pe_info": True,
    "extract_pe_metadata": True,
    "extract_advanced_pe": True,
    "extract_runtime_info": True,
    "extract_hexrays_details": True,
    "generate_cpp": False,
    "generate_asm": False,
    "use_interprocedural_analysis": True,
    "thunk_depth": None,
    "min_conf": None,
    "loop_analysis_max_depth": None,
    "max_xrefs": None,
    "oversized_func_size": None,
    "jumptable_max_insns": None,
    "ida_extra_args": None,
}

# Win32 NTFS-illegal path characters (Microsoft Win32 File Naming spec).
# Validated on path components AFTER Path.drive (including ':' to reject ADS).
_WIN32_ILLEGAL_PATH_CHARS = frozenset('<>\"|?*:')


def _validate_raw_path_string(raw_path: str, label: str) -> None:
    """Validate *raw_path* BEFORE ``Path.resolve()`` against traversal and Win32 NTFS rules."""
    if not raw_path or not isinstance(raw_path, str):
        raise ValueError(f"Invalid {label} path: empty or non-string")

    if "\x00" in raw_path or any(ord(ch) < 0x20 for ch in raw_path):
        raise ValueError(
            f"Suspicious path component detected in {label}: control character or NUL byte."
        )

    raw_p = Path(raw_path)
    # Check raw '..' traversal segments BEFORE Path.resolve() collapses them
    if ".." in raw_p.parts:
        raise ValueError(
            f"Suspicious path component detected: '..'. "
            f"Paths must not contain traversal sequences."
        )

    # Check NTFS-illegal characters (including ':' for Alternate Data Streams)
    # on all components AFTER the drive prefix (e.g. 'C:')
    drive = raw_p.drive
    remainder = raw_path[len(drive):] if drive and raw_path.startswith(drive) else raw_path
    for ch in remainder:
        if ch in _WIN32_ILLEGAL_PATH_CHARS:
            raise ValueError(
                f"Suspicious path component detected: '{ch}'. "
                f"Paths must not contain invalid Win32/NTFS characters or ADS streams."
            )


def normalize_comparison_flags(raw_flags: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize a flags dictionary for canonical comparison.

    Uses a blacklist (``NON_COMPARISON_FLAG_KEYS``) so any future analysis-affecting
    field added to ``AnalysisConfig`` is compared automatically. Missing keys on
    pre-upgrade stored DB rows are filled with their neutral defaults, and 0 values
    for optional integer caps are normalized to ``None``.
    """
    normalized: Dict[str, Any] = dict(DEFAULT_COMPARISON_FLAG_VALUES)
    for k, v in raw_flags.items():
        if k in NON_COMPARISON_FLAG_KEYS or k in NON_SERIALIZED_FIELDS:
            continue
        if k in ("loop_analysis_max_depth", "max_xrefs", "oversized_func_size", "jumptable_max_insns") and v == 0:
            v = None
        if k == "ida_extra_args" and v == "":
            v = None
        normalized[k] = v
    return normalized


@dataclass
class AnalysisConfig:
    """Configuration for PE binary analysis."""

    # Required paths
    sqlite_db_path: Path
    input_file_path: Path

    # Derived / runtime paths (computed in __post_init__ or set during extraction)
    output_dir: Path = field(init=False)
    common_db_path: Path = field(init=False)
    idb_cache_path: Optional[str] = None
    no_keep_idb: bool = False

    # Extraction flags
    extract_dangerous_apis: bool = True
    extract_strings: bool = True
    extract_stack_frame: bool = True
    extract_globals: bool = True
    analyze_loops: bool = True
    extract_pe_info: bool = True
    extract_pe_metadata: bool = True
    extract_advanced_pe: bool = True
    extract_runtime_info: bool = True
    extract_hexrays_details: bool = True
    generate_cpp: bool = False
    cpp_output_dir: Optional[Path] = None
    generate_asm: bool = False
    asm_output_dir: Optional[Path] = None

    # Behavior flags
    force_reanalyze: bool = False
    thunk_depth: Optional[int] = None
    min_conf: Optional[float] = None
    loop_analysis_max_depth: Optional[int] = None
    max_xrefs: Optional[int] = None

    # IDA 9.5+ analysis-affecting directives (recorded when non-zero/non-empty)
    oversized_func_size: Optional[int] = None
    jumptable_max_insns: Optional[int] = None
    ida_extra_args: Optional[str] = None

    # Advanced analysis options
    use_interprocedural_analysis: bool = True

    # Batch orchestration knobs (excluded from to_dict / analysis_flags comparison)
    run_id: Optional[str] = None
    lock_timeout_hours: Optional[float] = None
    max_failed_retries: Optional[int] = None

    # SQLite runtime behavior (excluded from to_dict / analysis_flags)
    sqlite_pragmas: Dict[str, Any] = field(default_factory=lambda: {
        "journal_mode": "WAL",
        "synchronous": "NORMAL",
        "cache_size": -2000000,
        "temp_store": "MEMORY",
        "busy_timeout_ms": 20000,
    })
    common_db_pragmas: Dict[str, Any] = field(default_factory=lambda: {
        "journal_mode": "WAL",
        "synchronous": "NORMAL",
        "cache_size": -2000000,
        "temp_store": "MEMORY",
        "busy_timeout_ms": 20000,
    })

    # Computed file metadata (excluded from to_dict / analysis_flags)
    file_hashes: dict = field(default_factory=dict)

    def __post_init__(self):
        if not isinstance(self.sqlite_db_path, Path):
            self.sqlite_db_path = Path(self.sqlite_db_path)
        if not isinstance(self.input_file_path, Path):
            self.input_file_path = Path(self.input_file_path)

        if not self.input_file_path.exists():
            raise ValueError(f"Input file does not exist: {self.input_file_path}")
        if not self.input_file_path.is_file():
            raise ValueError(f"Input path is not a file: {self.input_file_path}")

        if self.thunk_depth is not None:
            if not isinstance(self.thunk_depth, int) or self.thunk_depth < 0:
                raise ValueError(f"thunk_depth must be a non-negative integer, got: {self.thunk_depth}")
            if self.thunk_depth > 100:
                raise ValueError(f"thunk_depth too large (max 100), got: {self.thunk_depth}")

        if self.min_conf is not None:
            if not isinstance(self.min_conf, (int, float)) or not (10 <= self.min_conf <= 100):
                raise ValueError(f"min_conf must be between 10 and 100, got: {self.min_conf}")

        if self.loop_analysis_max_depth is not None:
            if not isinstance(self.loop_analysis_max_depth, int) or self.loop_analysis_max_depth < 1:
                raise ValueError(
                    f"loop_analysis_max_depth must be a positive integer, got: {self.loop_analysis_max_depth}"
                )

        if self.max_xrefs is not None:
            if not isinstance(self.max_xrefs, int) or self.max_xrefs < 1:
                raise ValueError(f"max_xrefs must be a positive integer, got: {self.max_xrefs}")

        for flag_name in (
            "extract_dangerous_apis",
            "extract_strings",
            "extract_stack_frame",
            "extract_globals",
            "analyze_loops",
            "extract_pe_info",
            "extract_pe_metadata",
            "extract_advanced_pe",
            "extract_runtime_info",
            "extract_hexrays_details",
            "generate_cpp",
            "generate_asm",
            "force_reanalyze",
            "use_interprocedural_analysis",
            "no_keep_idb",
        ):
            flag_value = getattr(self, flag_name)
            if not isinstance(flag_value, bool):
                raise ValueError(f"{flag_name} must be a boolean, got: {type(flag_value).__name__}")

        self.output_dir = self.sqlite_db_path.parent
        self.common_db_path = self.output_dir / "analyzed_files.db"

        if self.cpp_output_dir is not None and not isinstance(self.cpp_output_dir, Path):
            self.cpp_output_dir = Path(self.cpp_output_dir)
        if self.asm_output_dir is not None and not isinstance(self.asm_output_dir, Path):
            self.asm_output_dir = Path(self.asm_output_dir)

        self._apply_sqlite_pragma_env_overrides()

    def _apply_sqlite_pragma_env_overrides(self) -> None:
        raw_db = os.environ.get("EXTRACTOR_SQLITE_PRAGMAS_JSON")
        if raw_db:
            try:
                parsed = json.loads(raw_db)
                if isinstance(parsed, dict):
                    self.sqlite_pragmas.update(parsed)
            except Exception:
                pass

        raw_common = os.environ.get("EXTRACTOR_COMMON_DB_PRAGMAS_JSON")
        if raw_common:
            try:
                parsed = json.loads(raw_common)
                if isinstance(parsed, dict):
                    self.common_db_pragmas.update(parsed)
            except Exception:
                pass

    def get_sqlite_pragmas(self) -> Dict[str, Any]:
        return dict(self.sqlite_pragmas)

    def get_common_db_pragmas(self) -> Dict[str, Any]:
        return dict(self.common_db_pragmas)

    @classmethod
    def comparison_flags_from_cli_args(cls, args: Dict[str, Any]) -> Dict[str, Any]:
        """Build canonical comparison flags directly from parsed CLI args without
        requiring ``input_file_path`` or ``sqlite_db`` to exist on disk.

        Used by ``check_analyzed_files.py`` so pre-filter and locker compare the
        exact same canonical dict shape produced by ``AnalysisConfig.to_dict()``.
        """
        raw_min_conf = args["min_call_conf"] if args.get("min_call_conf") is not None else args.get("min_conf")
        min_conf = float(raw_min_conf) if raw_min_conf is not None else None

        def _opt_pos_int(key: str) -> Optional[int]:
            val = args.get(key)
            if val is None or val == 0:
                return None
            return int(val)

        raw = {
            "extract_dangerous_apis": bool(args.get("extract_dangerous_apis", True)),
            "extract_strings": bool(args.get("extract_strings", True)),
            "extract_stack_frame": bool(args.get("extract_stack_frame", True)),
            "extract_globals": bool(args.get("extract_globals", True)),
            "analyze_loops": bool(args.get("analyze_loops", True)),
            "extract_pe_info": bool(args.get("extract_pe_info", True)),
            "extract_pe_metadata": bool(args.get("extract_pe_metadata", True)),
            "extract_advanced_pe": bool(args.get("extract_advanced_pe", True)),
            "extract_runtime_info": bool(args.get("extract_runtime_info", True)),
            "extract_hexrays_details": bool(args.get("extract_hexrays_details", True)),
            "generate_cpp": bool(args.get("generate_cpp", False)),
            "generate_asm": bool(args.get("generate_asm", False)),
            "use_interprocedural_analysis": bool(args.get("use_interprocedural_analysis", True)),
            "thunk_depth": int(args["thunk_depth"]) if args.get("thunk_depth") is not None else None,
            "min_conf": min_conf,
            "loop_analysis_max_depth": _opt_pos_int("loop_analysis_max_depth"),
            "max_xrefs": _opt_pos_int("max_xrefs"),
            "oversized_func_size": _opt_pos_int("oversized_func_size"),
            "jumptable_max_insns": _opt_pos_int("jumptable_max_insns"),
            "ida_extra_args": (args.get("ida_extra_args") or None),
        }
        return normalize_comparison_flags(raw)

    @classmethod
    def from_ida_args(cls, args: dict, input_file: str) -> "AnalysisConfig":
        """Create AnalysisConfig from validated IDA command-line arguments."""
        raw_db = args.get("sqlite_db")
        _validate_raw_path_string(str(raw_db) if raw_db is not None else "", "sqlite_db")
        _validate_raw_path_string(str(input_file) if input_file is not None else "", "input_file")

        try:
            sqlite_db_path = Path(raw_db).resolve()
            input_file_path = Path(input_file).resolve()
        except (OSError, RuntimeError) as e:
            raise ValueError(f"Invalid path resolution: {e}")

        if not input_file_path.exists():
            raise ValueError(f"Input file does not exist: {input_file_path}")

        thunk_depth = args.get("thunk_depth")
        if thunk_depth is not None:
            try:
                thunk_depth = int(thunk_depth)
                if thunk_depth < 0 or thunk_depth > 100:
                    raise ValueError(f"thunk_depth must be 0-100, got: {thunk_depth}")
            except (TypeError, ValueError) as e:
                raise ValueError(f"Invalid thunk_depth: {e}")

        # Explicit None check so an invalid explicit 0 is caught by the 10..100 guard
        raw_min_conf = args["min_call_conf"] if args.get("min_call_conf") is not None else args.get("min_conf")
        min_conf = None
        if raw_min_conf is not None:
            try:
                min_conf = float(raw_min_conf)
                if not (10 <= min_conf <= 100):
                    raise ValueError(f"min_conf must be 10-100, got: {min_conf}")
            except (TypeError, ValueError) as e:
                raise ValueError(f"Invalid min_conf: {e}")

        loop_analysis_max_depth = args.get("loop_analysis_max_depth")
        if loop_analysis_max_depth is not None:
            try:
                loop_analysis_max_depth = int(loop_analysis_max_depth)
                if loop_analysis_max_depth < 1:
                    raise ValueError(f"loop_analysis_max_depth must be positive, got: {loop_analysis_max_depth}")
            except (TypeError, ValueError) as e:
                raise ValueError(f"Invalid loop_analysis_max_depth: {e}")

        max_xrefs = args.get("max_xrefs")
        if max_xrefs is not None:
            try:
                max_xrefs = int(max_xrefs)
                if max_xrefs < 1:
                    raise ValueError(f"max_xrefs must be positive, got: {max_xrefs}")
            except (TypeError, ValueError) as e:
                raise ValueError(f"Invalid max_xrefs: {e}")

        oversized_func_size = args.get("oversized_func_size")
        if oversized_func_size is not None:
            oversized_func_size = int(oversized_func_size) or None

        jumptable_max_insns = args.get("jumptable_max_insns")
        if jumptable_max_insns is not None:
            jumptable_max_insns = int(jumptable_max_insns) or None

        return cls(
            sqlite_db_path=sqlite_db_path,
            input_file_path=input_file_path,
            idb_cache_path=args.get("idb_cache_path"),
            no_keep_idb=bool(args.get("no_keep_idb", False)),
            extract_dangerous_apis=bool(args.get("extract_dangerous_apis", True)),
            extract_strings=bool(args.get("extract_strings", True)),
            extract_stack_frame=bool(args.get("extract_stack_frame", True)),
            extract_globals=bool(args.get("extract_globals", True)),
            analyze_loops=bool(args.get("analyze_loops", True)),
            extract_pe_info=bool(args.get("extract_pe_info", True)),
            extract_pe_metadata=bool(args.get("extract_pe_metadata", True)),
            extract_advanced_pe=bool(args.get("extract_advanced_pe", True)),
            extract_runtime_info=bool(args.get("extract_runtime_info", True)),
            extract_hexrays_details=bool(args.get("extract_hexrays_details", True)),
            generate_cpp=bool(args.get("generate_cpp", False)),
            cpp_output_dir=Path(args["cpp_output_dir"]) if args.get("cpp_output_dir") else None,
            generate_asm=bool(args.get("generate_asm", False)),
            asm_output_dir=Path(args["asm_output_dir"]) if args.get("asm_output_dir") else None,
            force_reanalyze=bool(args.get("force_reanalyze", False)),
            use_interprocedural_analysis=bool(args.get("use_interprocedural_analysis", True)),
            thunk_depth=thunk_depth,
            min_conf=min_conf,
            loop_analysis_max_depth=loop_analysis_max_depth,
            max_xrefs=max_xrefs,
            oversized_func_size=oversized_func_size,
            jumptable_max_insns=jumptable_max_insns,
            ida_extra_args=args.get("ida_extra_args") or None,
            run_id=args.get("run_id"),
            lock_timeout_hours=float(args["lock_timeout_hours"]) if args.get("lock_timeout_hours") is not None else None,
            max_failed_retries=int(args["max_failed_retries"]) if args.get("max_failed_retries") is not None else None,
        )

    def to_dict(self) -> dict:
        """Convert config to dictionary derived from dataclass fields minus ``NON_SERIALIZED_FIELDS``."""
        out: Dict[str, Any] = {}
        for f in fields(self):
            if f.name in NON_SERIALIZED_FIELDS:
                continue
            val = getattr(self, f.name)
            if f.name == "sqlite_db_path":
                out["sqlite_db"] = str(val)
            elif isinstance(val, Path):
                out[f.name] = str(val)
            else:
                out[f.name] = val
        return out

    def to_comparison_flags(self) -> Dict[str, Any]:
        """Return canonical comparison flags (same shape used by check_analyzed_files.py)."""
        return normalize_comparison_flags(self.to_dict())

    def to_analysis_flags_json(self) -> str:
        """Serialize analysis flags to sorted JSON for ``analyzed_files.analysis_flags``."""
        flags = self.to_dict()
        flags_normalized = {k: v for k, v in flags.items() if k != "force_reanalyze"}
        return json.dumps(flags_normalized, sort_keys=True)

    def get_analysis_args_dict(self) -> dict:
        """Get analysis arguments in the format expected by extract_all_functions()."""
        return {
            "extract_dangerous_apis": self.extract_dangerous_apis,
            "extract_strings": self.extract_strings,
            "extract_stack_frame": self.extract_stack_frame,
            "extract_globals": self.extract_globals,
            "analyze_loops": self.analyze_loops,
            "extract_hexrays_details": self.extract_hexrays_details,
            "use_interprocedural_analysis": self.use_interprocedural_analysis,
            "force_reanalyze": self.force_reanalyze,
            "generate_cpp": self.generate_cpp,
            "generate_asm": self.generate_asm,
            "loop_analysis_max_depth": self.loop_analysis_max_depth,
            "max_xrefs": self.max_xrefs,
        }
