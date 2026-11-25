"""
IDA-free command-line argument parser shared by ``pe_context_extractor`` and
``deep_extract/utils/check_analyzed_files.py``.

Defining the parser in one standalone module ensures PowerShell, the Python
pre-filter, and the IDA plugin always parse the exact same flags and defaults.
"""

import argparse
from typing import Any, Dict, List, Optional


# CLI dest -> AnalysisConfig field alias mapping (for parser completeness tests)
CLI_DEST_TO_CONFIG_FIELD: Dict[str, str] = {
    "sqlite_db": "sqlite_db_path",
    "min_call_conf": "min_conf",
}


def build_argument_parser(require_sqlite_db: bool = True) -> argparse.ArgumentParser:
    """Build the DeepExtract CLI argument parser.

    Args:
        require_sqlite_db: True when invoked by IDA/main.py; False when invoked
            by ``check_analyzed_files.py`` which inspects batch-level flags before
            per-job ``--sqlite-db`` paths are assigned.
    """
    parser = argparse.ArgumentParser(description="PE File Context Extractor for IDA Pro")
    parser.add_argument(
        "--sqlite-db",
        required=require_sqlite_db,
        default=None,
        help="Absolute path to the SQLite database",
    )

    # Feature toggles (default True)
    parser.add_argument("--no-extract-dangerous-apis", action="store_false", dest="extract_dangerous_apis", default=True)
    parser.add_argument("--no-extract-strings", action="store_false", dest="extract_strings", default=True)
    parser.add_argument("--no-extract-stack-frame", action="store_false", dest="extract_stack_frame", default=True)
    parser.add_argument("--no-extract-globals", action="store_false", dest="extract_globals", default=True)
    parser.add_argument("--no-analyze-loops", action="store_false", dest="analyze_loops", default=True)
    parser.add_argument("--no-pe-info", action="store_false", dest="extract_pe_info", default=True)
    parser.add_argument("--no-pe-metadata", action="store_false", dest="extract_pe_metadata", default=True)
    parser.add_argument("--no-advanced-pe", action="store_false", dest="extract_advanced_pe", default=True)
    parser.add_argument("--no-runtime-info", action="store_false", dest="extract_runtime_info", default=True)
    parser.add_argument("--no-hexrays-details", action="store_false", dest="extract_hexrays_details", default=True)
    parser.add_argument("--no-interprocedural", action="store_false", dest="use_interprocedural_analysis", default=True)

    # Config toggles (default False or None)
    parser.add_argument("--force-reanalyze", action="store_true", default=False)
    parser.add_argument("--generate-cpp", action="store_true", default=False)
    parser.add_argument(
        "--cpp-output-dir",
        type=str,
        default=None,
        help="Directory for C++ output files (defaults to extracted_raw_code/ next to db)",
    )
    parser.add_argument("--generate-asm", action="store_true", default=False)
    parser.add_argument(
        "--asm-output-dir",
        type=str,
        default=None,
        help="Directory for ASM output files (defaults to same as cpp-output-dir or extracted_raw_code/ next to db)",
    )
    parser.add_argument("--thunk-depth", type=int, default=None)
    parser.add_argument("--min-call-conf", type=float, default=None)
    parser.add_argument("--loop-analysis-max-depth", type=int, default=None)
    parser.add_argument("--max-xrefs", type=int, default=None)

    # IDA 9.5+ analysis-affecting directives (recorded in analysis_flags when supplied)
    parser.add_argument("--oversized-func-size", type=int, default=None)
    parser.add_argument("--jumptable-max-insns", type=int, default=None)
    parser.add_argument("--ida-extra-args", type=str, default=None)

    # Operational / batch orchestration parameters (excluded from flag comparison)
    parser.add_argument("--run-id", type=str, default=None)
    parser.add_argument("--lock-timeout-hours", type=float, default=None)
    parser.add_argument("--max-failed-retries", type=int, default=None)
    parser.add_argument("--idb-cache-path", type=str, default=None)
    parser.add_argument("--no-keep-idb", action="store_true", default=False)

    return parser


def parse_argv(argv: List[str], require_sqlite_db: bool = True) -> Optional[Dict[str, Any]]:
    """Parse *argv* with ``build_argument_parser``. Returns dict or None on parse error.

    Normalizes ``["--ida-extra-args", "-O..."]`` into ``"--ida-extra-args=-O..."``
    so leading-dash IDA switches are accepted by Python's ``argparse``.
    """
    normalized_argv: List[str] = []
    i = 0
    while i < len(argv):
        tok = str(argv[i])
        if tok == "--ida-extra-args" and i + 1 < len(argv):
            normalized_argv.append(f"--ida-extra-args={argv[i + 1]}")
            i += 2
            continue
        normalized_argv.append(tok)
        i += 1

    parser = build_argument_parser(require_sqlite_db=require_sqlite_db)
    try:
        ns = parser.parse_args(normalized_argv)
        return vars(ns)
    except SystemExit:
        return None
