"""Unit tests for Schema v4 creation and v3 -> v4 migration.

Fails-Before / Passes-After gate for Schema v4:
- CURRENT_SCHEMA_VERSION == 4
- file_info adds pe_image_base, ida_image_base, pe_header_blob,
  data_directories, and tls_directory
- imports widens uniqueness to UNIQUE(module_name, mangled_name, iat_ea)
- segments table is created with compressed segment blob columns
- v3 -> v4 migration preserves existing rows, is idempotent, and passes
  validate_schema_version + validate_schema_structure
"""

import sqlite3

from deep_extract import schema


_V4_ONLY_FILE_INFO_COLS = {
    "pe_image_base",
    "ida_image_base",
    "pe_header_blob",
    "data_directories",
    "tls_directory",
}
_V4_ONLY_TABLES = {"segments"}
_V3_ONLY_FUNCTION_COLS = {"function_end_address", "function_size", "function_flags"}
_V3_ONLY_TABLES = {"imports", "globals"}


def _make_v3_db() -> sqlite3.Connection:
    """Build a realistic v3 DB (file_info without v4 cols, v3 imports UNIQUE, no segments)."""
    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE TABLE schema_version (version INTEGER PRIMARY KEY, description TEXT, "
        "applied_timestamp TIMESTAMP, migration_notes TEXT)"
    )
    conn.execute("INSERT INTO schema_version (version, description) VALUES (3, 'v3')")
    for table_name, cols in schema.get_expected_schema().items():
        if table_name == "schema_version" or table_name in _V4_ONLY_TABLES:
            continue
        kept = []
        for col_def in cols:
            parts = col_def.strip().split()
            if table_name == "file_info" and parts and parts[0] in _V4_ONLY_FILE_INFO_COLS:
                continue
            if table_name == "imports" and col_def.strip().upper().startswith("UNIQUE("):
                # Legacy v3 uniqueness key
                kept.append("UNIQUE(module_name, mangled_name)")
                continue
            kept.append(col_def)
        conn.execute(f"CREATE TABLE {table_name} ({', '.join(kept)})")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_imports_func_name "
        "ON imports(function_name COLLATE NOCASE)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_imports_module "
        "ON imports(module_name COLLATE NOCASE)"
    )
    return conn


def _columns(conn: sqlite3.Connection, table: str) -> set:
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}


def _tables(conn: sqlite3.Connection) -> set:
    return {
        row[0]
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
    }


def test_current_schema_version_is_four():
    assert schema.CURRENT_SCHEMA_VERSION == 4


def test_expected_schema_includes_v4_artifacts():
    expected = schema.get_expected_schema()
    file_info_cols = {
        c.strip().split()[0]
        for c in expected["file_info"]
        if c.strip() and c.strip().split()[0].split("(", 1)[0].upper() not in ("PRIMARY", "FOREIGN", "UNIQUE", "CHECK", "CONSTRAINT")
    }
    assert _V4_ONLY_FILE_INFO_COLS <= file_info_cols
    assert "segments" in expected
    seg_cols = {c.strip().split()[0] for c in expected["segments"]}
    assert {
        "seg_index",
        "name",
        "start_ea",
        "end_ea",
        "virtual_size",
        "perm",
        "seg_type",
        "compression",
        "data_blob",
    } <= seg_cols
    assert any(
        "UNIQUE(module_name, mangled_name, iat_ea)" in c
        for c in expected["imports"]
    )


def test_v3_to_v4_migration_adds_columns_segments_and_widens_imports_unique():
    conn = _make_v3_db()
    conn.execute(
        "INSERT INTO file_info (file_path, base_dir, file_name) VALUES ('C:/a.dll', 'C:/', 'a.dll')"
    )
    conn.execute(
        "INSERT INTO imports (module_name, raw_module_name, is_api_set, is_delay_loaded, "
        "function_name, mangled_name, ordinal, iat_ea, function_signature_extended) "
        "VALUES ('CRYPT32.dll', 'CRYPT32.dll', 0, 1, 'CryptMsgClose', 'CryptMsgClose', NULL, 6443634712, 'CryptMsgClose')"
    )
    conn.commit()

    assert schema.get_current_schema_version(conn) == 3
    ok = schema.migrate_schema(conn, 3, 4)
    assert ok, "migrate_schema v3->v4 must succeed"
    assert schema.get_current_schema_version(conn) == 4

    fi_cols = _columns(conn, "file_info")
    assert _V4_ONLY_FILE_INFO_COLS <= fi_cols
    assert "segments" in _tables(conn)

    # Existing rows preserved
    assert conn.execute("SELECT file_name FROM file_info").fetchone()[0] == "a.dll"
    assert conn.execute("SELECT COUNT(*) FROM imports").fetchone()[0] == 1

    # Widened UNIQUE(module_name, mangled_name, iat_ea) allows a second distinct
    # slot EA for the same (module_name, mangled_name) without silently dropping it.
    conn.execute(
        "INSERT OR IGNORE INTO imports (module_name, raw_module_name, is_api_set, is_delay_loaded, "
        "function_name, mangled_name, ordinal, iat_ea, function_signature_extended) "
        "VALUES ('CRYPT32.dll', 'CRYPT32.dll', 0, 1, 'CryptMsgClose', 'CryptMsgClose', NULL, 6443634720, 'CryptMsgClose')"
    )
    assert conn.execute("SELECT COUNT(*) FROM imports").fetchone()[0] == 2

    # Same (module_name, mangled_name, iat_ea) is still deduplicated
    conn.execute(
        "INSERT OR IGNORE INTO imports (module_name, raw_module_name, is_api_set, is_delay_loaded, "
        "function_name, mangled_name, ordinal, iat_ea, function_signature_extended) "
        "VALUES ('CRYPT32.dll', 'CRYPT32.dll', 0, 1, 'CryptMsgClose', 'CryptMsgClose', NULL, 6443634720, 'CryptMsgClose')"
    )
    assert conn.execute("SELECT COUNT(*) FROM imports").fetchone()[0] == 2

    # Post-migration validation passes cleanly
    ver_ok, ver_msg = schema.validate_schema_version(conn, 4)
    assert ver_ok, ver_msg
    struct_ok, struct_errs = schema.validate_schema_structure(conn)
    assert struct_ok, struct_errs


def test_v3_to_v4_migration_is_idempotent():
    conn = _make_v3_db()
    assert schema.migrate_schema(conn, 3, 4)
    # Re-running migration on an already-v4 DB must succeed cleanly
    assert schema.migrate_schema(conn, 3, 4)
    assert schema.get_current_schema_version(conn) == 4
    struct_ok, struct_errs = schema.validate_schema_structure(conn)
    assert struct_ok, struct_errs


def test_sequential_v1_to_v4_migration():
    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE TABLE schema_version (version INTEGER PRIMARY KEY, description TEXT, "
        "applied_timestamp TIMESTAMP, migration_notes TEXT)"
    )
    conn.execute("INSERT INTO schema_version (version, description) VALUES (1, 'v1')")
    v1_drop_func = _V3_ONLY_FUNCTION_COLS | {"function_address"}
    for table_name, cols in schema.get_expected_schema().items():
        if table_name == "schema_version" or table_name in (_V3_ONLY_TABLES | _V4_ONLY_TABLES):
            continue
        kept = []
        for c in cols:
            parts = c.strip().split()
            if not parts:
                continue
            if table_name == "functions" and parts[0] in v1_drop_func:
                continue
            if table_name == "file_info" and parts[0] in _V4_ONLY_FILE_INFO_COLS:
                continue
            kept.append(c)
        conn.execute(f"CREATE TABLE {table_name} ({', '.join(kept)})")

    assert schema.migrate_schema(conn, 1, 4)
    assert schema.get_current_schema_version(conn) == 4
    struct_ok, struct_errs = schema.validate_schema_structure(conn)
    assert struct_ok, struct_errs


def test_check_and_validate_schema_initializes_fresh_v4_on_disk(tmp_path):
    db_path = tmp_path / "fresh_v4.db"
    ok, msg = schema.check_and_validate_schema(str(db_path))
    assert ok, msg
    conn = sqlite3.connect(str(db_path))
    assert schema.get_current_schema_version(conn) == 4
    conn.close()
