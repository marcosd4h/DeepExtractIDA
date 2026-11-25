import re
import os
import json
import bisect

# Function type classification constants
FT_UNK = 0    # Unknown function type
FT_GEN = 1    # General internal function
FT_LIB = 2    # Static library function  
FT_API = 3    # Windows API function
FT_MEM = 4    # Memory/indirect call
FT_VTB = 8    # VTable reference
FT_SYS = 16   # Syscall stub / inlined syscall

# IDA func_t flag constant (mirrors ida_funcs.FUNC_LIB so IDA-free modules
# like cpp_generator, asm_generator, and module_profile need not import IDA).
IDA_FUNC_LIB = 0x00000004

# Process exit codes
EXIT_SUCCESS = 0
EXIT_FAILURE = 1
EXIT_ARG_ERROR = 2
EXIT_UNSUPPORTED_SDK = 3

# Analysis Limits
MAX_TLS_CALLBACKS = 256          # Maximum TLS callbacks to enumerate
MAX_ANALYSIS_ERRORS = 100        # Maximum analysis_errors entries serialized per function
DEFAULT_THUNK_DEPTH = 5          # Default depth for thunk resolution
CACHE_MAX_SIZE = 100000          # Maximum memoization cache entries
VTABLE_SEARCH_LIMIT = 20         # Backward instruction search limit for vtable analysis
JUMP_TABLE_MAX_ENTRIES = 100     # Maximum jump table entries to process
JUMP_TABLE_MAX_MISSES = 3        # Sparse table gap tolerance

# Function Extraction Limits (Centralized magic numbers)
MAX_ASSEMBLY_LINES = 900000      # Maximum assembly lines per function to prevent memory exhaustion
MAX_REGISTER_TRACKING_DEPTH = 15 # Maximum instructions to track backward for register loads
CONTEXT_SEARCH_RANGE = 50        # Instructions to search around call site for context validation

# VTable Analysis Limits
MAX_VTABLE_OFFSET = 0x1000       # Maximum reasonable vtable offset (4KB)

# Call Validation Thresholds
SUSPICIOUS_CALL_DISTANCE = 0x10000000  # 256MB - calls beyond this are suspicious
LOW_ADDRESS_THRESHOLD = 0x10000        # 64KB - very low addresses are suspicious

# Jump Table Analysis Thresholds
MIN_JUMP_TABLE_CONFIDENCE = 30.0       # Minimum confidence percentage to accept jump table detection

# Xref Serialization Configuration
DEFAULT_MAX_XREFS = 500000       # Default maximum xrefs serialized per JSON xref field
MIN_MAX_XREFS = 1000             # Minimum accepted EXTRACTOR_MAX_XREFS override

# Loop Analysis Configuration
DEFAULT_LOOP_BLOCK_LIMIT = 5000  # Default maximum basic blocks before skipping loop analysis
DEFAULT_LOOP_ANALYSIS_MAX_DEPTH = 5000  # Default recursion depth guard for loop graph traversal
LOOP_ANALYSIS_WARNING_THRESHOLD = 500  # Warn when function exceeds this block count

# Batch Processing Configuration
BATCH_SIZE_SMALL_BINARY = 200    # Batch size for binaries with < 500 functions
BATCH_SIZE_MEDIUM_BINARY = 100   # Batch size for binaries with 500-5000 functions
BATCH_SIZE_LARGE_BINARY = 50     # Batch size for binaries with > 5000 functions
SMALL_BINARY_THRESHOLD = 500     # Function count threshold for small binaries
LARGE_BINARY_THRESHOLD = 5000    # Function count threshold for large binaries

# Decompilation Configuration
DECOMPILATION_SIZE_WARNING = 1000000  # Function size in bytes to trigger warning (1MB)
DECOMPILATION_TIMEOUT_WARNING = 30.0  # Seconds after which decompilation is considered slow
DECOMPILATION_TIMEOUT = 600           # Hard timeout (seconds) per function, decompilation is skipped if exceeded
DECOMPILATION_MIN_OUTPUT_LENGTH = 10  # Minimum length for valid decompiled output

# Decompilation Failure Sentinel Strings
# These are stored in the DB when Hex-Rays fails for various reasons.
# Used to filter functions from C++/ASM output and to compute accurate stats.
DECOMPILATION_FAILURE_EXACT = frozenset({
    "Decompiler not available",
    "Decompiler returned None",
    "Decompilation produced empty output",
    "Decompilation timed out",
    "Decompilation skipped (blacklisted)",
})
DECOMPILATION_FAILURE_PREFIX = "Decompilation failed:"


def is_decompilation_failure(code: str) -> bool:
    """Return True if *code* is a sentinel placeholder rather than real pseudocode."""
    if not code:
        return True
    return code in DECOMPILATION_FAILURE_EXACT or code.startswith(DECOMPILATION_FAILURE_PREFIX)


# SQL WHERE clause fragment that excludes all decompilation failure sentinels.
# Intended for embedding in raw SQL queries where the Python helper cannot be used.
DECOMPILATION_FAILURE_SQL_FILTER = (
    "decompiled_code IS NOT NULL "
    "AND decompiled_code != 'Decompiler not available' "
    "AND decompiled_code != 'Decompiler returned None' "
    "AND decompiled_code != 'Decompilation produced empty output' "
    "AND decompiled_code != 'Decompilation timed out' "
    "AND decompiled_code != 'Decompilation skipped (blacklisted)' "
    "AND decompiled_code NOT LIKE 'Decompilation failed:%'"
)

DECOMPILATION_FAILURE_SQL_MATCH = (
    "decompiled_code IS NULL "
    "OR decompiled_code = 'Decompiler not available' "
    "OR decompiled_code = 'Decompiler returned None' "
    "OR decompiled_code = 'Decompilation produced empty output' "
    "OR decompiled_code = 'Decompilation timed out' "
    "OR decompiled_code = 'Decompilation skipped (blacklisted)' "
    "OR decompiled_code LIKE 'Decompilation failed:%'"
)

# Per-module decompilation blacklist.
# Empty by default: IDA 9.5's native set_decompiler_timeout() / MERR_TIMEOUT
# (and _DecompileTimeoutHook on IDA 9.1-9.4) bound slow functions structurally
# without hardcoded module-specific overrides.
DECOMPILATION_BLACKLIST: dict = {}

# Database Performance Configuration
COMMIT_TIME_SLOW_THRESHOLD = 2.0  # Seconds - reduce batch size if commit takes longer
BATCH_SIZE_MIN = 25               # Minimum batch size
BATCH_SIZE_MAX = 500              # Maximum batch size
BATCH_SIZE_REDUCTION_FACTOR = 2   # Factor to reduce batch size when slow
BATCH_SIZE_INCREASE_AMOUNT = 50   # Amount to increase batch size when fast
COMMIT_TIME_FAST_THRESHOLD = 0.5  # Seconds - increase batch size if commit is faster

# Progress Reporting Configuration
PROGRESS_REPORT_PERCENTAGE = 10   # Report progress every N percent

# Inter-procedural Analysis Configuration
INTERPROCEDURAL_ENABLED = True           # Enable/disable inter-procedural analysis
INTERPROCEDURAL_MAX_DEPTH = 3            # Maximum call chain depth to analyze
INTERPROCEDURAL_MAX_CALLEES = 5          # Max callees to analyze per function
INTERPROCEDURAL_MAX_CALLERS = 5          # Max callers to analyze per function
INTERPROCEDURAL_CONFIDENCE_THRESHOLD = 50.0  # Min confidence before trying deeper analysis

# Crypto Detection Constants (for TLS callback analysis)
CRYPTO_CONSTANTS = frozenset([
    0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476,  # MD5 constants
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,  # SHA-256 constants
    0x01234567, 0x89ABCDEF, 0xFEDCBA98, 0x76543210   # Common crypto constants
])

# Anti-debugging API patterns (for TLS callback security analysis)
ANTI_DEBUG_APIS = frozenset([
    'isdebuggerpresent', 'checkremotedebuggerpresent',
    'ntquerysysteminformation', 'ntqueryinformationprocess',
    'ntsetinformationthread',
    'ntqueryobject',  # Querying debug objects
    'zwqueryinformationprocess',  # Kernel-mode variant of NtQueryInformationProcess
    'outputdebugstringa', 'outputdebugstringw',
    'findwindowa', 'findwindoww',  # Looking for debugger windows
    'getwindowthreadprocessid',  # Detecting debugger processes
    'createtoolhelp32snapshot', 'process32first', 'process32next',  # Process enumeration
    'queryperformancecounter', 'gettickcount', 'gettickcount64',  # Timing checks
    'ntcreatethreadex',  # Thread hiding
    'zwsetsystemtime',  # System manipulation
])

# Validation Scoring Constants
VALIDATION_SCORES = {
    'instruction_context_valid': 20,
    'target_address_valid': 25,
    'call_flow_valid': 20,
    'function_signature_valid': 15,
    'context_consistent': 10,
    'high_confidence_analysis': 10,
    'medium_confidence_analysis': 5,
    'target_in_same_segment': 2,
    'base_in_data_segment': 20,
    'is_indirect_jump': 20
}

VALIDATION_PENALTIES = {
    'obvious_data_location': 20,
    'unaligned_address': 15,
    'very_small_function': 10,
    'no_code_at_target': 25
}

# --- Data Loading ---

def _load_json_data(filename, default=None):
    """Helper to load JSON data from the data directory."""
    if default is None:
        default = {}
    try:
        current_dir = os.path.dirname(os.path.realpath(__file__))
        data_path = os.path.join(current_dir, 'data', filename)
        if os.path.exists(data_path):
            with open(data_path, 'r') as f:
                return json.load(f)
    except Exception:
        # In case of error (e.g. file not found), return default
        # Logging is not available here to avoid circular imports
        pass
    return default


# Valid PE module extensions for API-set target resolution.
# Windows API-sets can map to .dll, .drv (e.g. winspool.drv), .sys (kernel
# drivers like win32kfull.sys, dxgkrnl.sys), or .exe modules.
_VALID_MODULE_EXTENSIONS = ('.dll', '.drv', '.sys', '.exe')


def _load_apiset_map_from_path(path: str) -> dict:
    """Load API-set mappings from a JSON file path."""
    try:
        if not path or not os.path.exists(path):
            return {}
        with open(path, 'r') as f:
            raw = json.load(f)
    except Exception:
        return {}

    # Support both dict-form and list-form inputs.
    if isinstance(raw, dict):
        return _sanitize_apiset_map(raw)

    if isinstance(raw, list):
        converted = {}
        for entry in raw:
            if not isinstance(entry, dict):
                continue
            api_set = entry.get("apiSetName")
            hosts = entry.get("hosts") or []
            if not isinstance(api_set, str) or not hosts:
                continue
            host = hosts[0]
            if not isinstance(host, str) or not host.strip():
                continue  # Skip empty or whitespace-only host values
            key = api_set.lower()
            if not key.endswith(".dll"):
                key += ".dll"
            value = host.lower().strip()
            # Only append .dll if the value doesn't already have a valid PE
            # module extension (e.g. .sys, .drv are legitimate targets).
            if not any(value.endswith(ext) for ext in _VALID_MODULE_EXTENSIONS):
                value += ".dll"
            converted[key] = value
        return _sanitize_apiset_map(converted)

    return {}

# Load API-Set map
def _sanitize_apiset_map(raw_map: dict) -> dict:
    """Remove malformed entries, normalize key casing, and skip self-referencing entries."""
    sanitized = {}
    if not isinstance(raw_map, dict):
        return sanitized
    for key, value in raw_map.items():
        if not isinstance(key, str) or not isinstance(value, str):
            continue
        normalized_key = key.lower()
        normalized_value = value.lower().strip()
        if not normalized_key.endswith(".dll"):
            normalized_key += ".dll"
        # Reject empty values or values that are not valid PE module names
        if not normalized_value or not any(normalized_value.endswith(ext) for ext in _VALID_MODULE_EXTENSIONS):
            continue
        # Skip self-referencing entries (key == value provides no resolution)
        if normalized_key == normalized_value:
            continue
        sanitized[normalized_key] = normalized_value
    return sanitized

APISET_MAP = _sanitize_apiset_map(_load_json_data('apisets.json', default={}))
_APISET_KEYS_SORTED = sorted(APISET_MAP.keys())
_UNRESOLVED_APISET_LOGGED = set()


def _log_unresolved_apiset(module_name: str, reason: str) -> None:
    """Best-effort logging for unresolved API-set entries."""
    if module_name in _UNRESOLVED_APISET_LOGGED:
        return
    _UNRESOLVED_APISET_LOGGED.add(module_name)
    try:
        from .logging_utils import debug_print
        debug_print(f"WARNING - Unresolved API-set '{module_name}': {reason}")
    except Exception:
        # Avoid raising from constants module
        pass

# Load Dangerous APIs (convert list back to set for O(1) lookup).
# Normalize to lowercase + stripped so the set keys use the SAME casing that
# ``is_dangerous_api`` queries with (``func_name.lower()``). Without this, the
# 92 mixed-case entries shipped in dangerous_apis.json (e.g. "CreateMutex") are
# unreachable because the query is lowercased but the raw set keys are not.
_dangerous_api_list = _load_json_data('dangerous_apis.json', default=[])
DANGEROUS_API_CALLS = {str(e).strip().lower() for e in _dangerous_api_list if str(e).strip()}


# --- Helper Functions ---

def resolve_apiset(module_name: str, log_unresolved: bool = True) -> str:
    """
    Resolve an API-set module name to its concrete implementation with best-fit matching.
    
    Logs unresolved API-sets to track Windows API evolution.
    
    :param module_name: The API-set module name to resolve
    :param log_unresolved: Whether to log when API-set cannot be resolved
    :return: The resolved concrete DLL name (or original if not resolvable)
    """
    if not module_name:
        return module_name
    
    # Store original for comparison
    original_module = module_name
    
    # Normalize to lowercase for lookup
    normalized = module_name.lower()
    if not normalized.endswith(".dll"):
        normalized += ".dll"
    
    # 1. Exact match
    if normalized in APISET_MAP:
        return APISET_MAP[normalized]
    
    # 2. Best-fit matching by progressively shortening the version suffix.
    # The regex looks for patterns like '-l1-1-0' at the end of the DLL name.
    # Updated regex to handle broader version patterns like l2-1-0 vs l1-1-0
    match = re.search(r'(-l\d+(?:-\d+)*)\.dll$', normalized)
    if match:
        # The part of the name before the version string, e.g., "api-ms-win-core-foo"
        base_name = normalized[:match.start(1)]
        
        # The version string itself, e.g., "-l1-1-0"
        version_part = match.group(1)
        
        # Split the version string into components, e.g., ['', 'l1', '1', '0']
        version_components = version_part.split('-')
        
        # Strategy A: Prefix matching (existing)
        # Iterate from most specific to least specific version prefix
        for i in range(len(version_components), 1, -1):
            # Create a prefix to search for, e.g., "api-ms-win-core-foo-l1-1-"
            prefix = base_name + '-'.join(version_components[:i]) + '-'
            
            # Find keys starting with prefix via binary search over a sorted key list.
            # This avoids scanning the full APISET_MAP for each prefix attempt.
            left = bisect.bisect_left(_APISET_KEYS_SORTED, prefix)
            right = bisect.bisect_left(_APISET_KEYS_SORTED, prefix + '\uffff')
            candidates = _APISET_KEYS_SORTED[left:right]

            if candidates:
                # Keys are sorted ascending; best-fit is the highest version, which will
                # be the last key in the candidate range.
                best_key = candidates[-1]
                resolved = APISET_MAP[best_key]
                return resolved

        # Strategy B: Fuzzy Base Name Matching (New)
        # If specific version prefixes failed, try to find ANY version of this API set.
        # This handles cases like 'l2-1-0' requested but only 'l1-1-0' available.
        # Search for "api-ms-win-core-foo-l"
        prefix = base_name + '-l'
        left = bisect.bisect_left(_APISET_KEYS_SORTED, prefix)
        right = bisect.bisect_left(_APISET_KEYS_SORTED, prefix + '\uffff')
        candidates = _APISET_KEYS_SORTED[left:right]
        
        if candidates:
            # Return the highest available version as best guess
            best_key = candidates[-1]
            return APISET_MAP[best_key]

    # If no match is found, log it for tracking API evolution
    # (Logging disabled here to keep constants.py pure)
    
    # Return original module name as fallback (optionally log if it looks like an API-set)
    if log_unresolved:
        normalized_lower = normalized.lower()
        if normalized_lower.startswith(("api-", "api-ms-", "ext-")) or "-l" in normalized_lower:
            _log_unresolved_apiset(normalized, "no mapping found")
    return module_name


def _strip_import_prefix(sym_name: str) -> str:
    """
    Removes common import-thunk prefixes (__imp_load_, __imp_, _imp_, _o_).
    
    :param sym_name: The symbol name to process
    :return: The symbol name with prefixes removed
    """
    if not sym_name:
        return sym_name
    # Handle prefixes in order of specificity (longest first)
    for prefix in ("__imp_load_", "__imp_", "_imp_", "_o__", "_o_"):
        if sym_name.startswith(prefix):
            return sym_name[len(prefix):]
    return sym_name


def is_dangerous_api(func_name: str) -> bool:
    """
    Check if a function name (with or without import prefixes, x86 stdcall ``(x,...)``
    stubs, or x86 cdecl leading ``_``) is a dangerous API call.
    """
    if not func_name:
        return False

    # Check the raw name first
    if func_name.lower() in DANGEROUS_API_CALLS:
        return True

    # Strip import prefixes and check again
    stripped_name = _strip_import_prefix(func_name)
    if stripped_name.lower() in DANGEROUS_API_CALLS:
        return True

    # Check for WPP_ prefix (Windows software tracing)
    if stripped_name.startswith("WPP_"):
        return True

    # Normalize 32-bit x86 IDA decorations: trailing "(x,x,...)" stub and cdecl leading "_"
    base_name = stripped_name
    if "(" in base_name and base_name.endswith(")"):
        base_name = base_name.split("(", 1)[0].strip()
        if base_name.lower() in DANGEROUS_API_CALLS:
            return True
    if base_name.startswith("_") and len(base_name) > 1:
        if base_name.lstrip("_").lower() in DANGEROUS_API_CALLS:
            return True

    return False
