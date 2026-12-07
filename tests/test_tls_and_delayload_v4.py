"""Unit tests for Schema v4 PE Header, Static TLS Directory, Delay-Load .didat EAs,
bare-.i64 `$ PE header` netnode fallback, and `.bss` 0x00-filled `segments` blobs.

Designed as Fails-Before / Passes-After verification gates.
"""

import importlib.util
import pathlib
import sqlite3
import struct
import sys
import types
import zlib
from unittest import mock

from deep_extract import schema
from deep_extract.imports_globals_helpers import flatten_imports_rows


_DEEP = pathlib.Path(__file__).resolve().parent.parent / "deep_extract"
_BADADDR = 0xFFFFFFFFFFFFFFFF


def _load_pe_metadata(extra_mocks=None):
    """Load deep_extract/pe_metadata.py under isolated IDA module stubs."""
    stub_names = [
        "ida_allins", "ida_auto", "ida_bytes", "ida_dbg", "ida_entry",
        "ida_frame", "ida_funcs", "ida_gdl", "ida_hexrays", "ida_ida",
        "ida_idaapi", "ida_idp", "ida_kernwin", "ida_lines", "ida_loader",
        "ida_nalt", "ida_name", "ida_netnode", "ida_problems", "ida_pro",
        "ida_range", "ida_segment", "ida_strlist", "ida_struct", "ida_tryblks",
        "ida_typeinf", "ida_ua", "ida_xref", "idaapi", "idc", "idautils",
    ]
    mods = {}
    for name in stub_names:
        m = types.ModuleType(name)
        m.BADADDR = _BADADDR
        mods[name] = m
    mods["ida_idaapi"].BADADDR = _BADADDR
    mods["ida_pro"].IDA_SDK_VERSION = 950
    mods["ida_idp"].PLFM_386 = 0
    mods["ida_idp"].ph_get_id = lambda: 0
    mods["ida_segment"].SEG_XTRN = 1
    mods["ida_segment"].SEG_CODE = 2
    mods["ida_segment"].SEG_DATA = 3
    mods["ida_segment"].SEG_ABSSYM = 10
    mods["ida_segment"].SEGPERM_EXEC = 1
    mods["ida_segment"].SEGPERM_WRITE = 2
    mods["ida_segment"].SEGPERM_READ = 4
    mods["ida_ida"].inf_is_64bit = lambda: True

    name_ext_stub = types.ModuleType("deep_extract.name_extraction")
    name_ext_stub.get_raw_long_function_name = lambda n: (n, n)
    name_ext_stub.get_extended_function_signature = lambda ea: ""
    mods["deep_extract.name_extraction"] = name_ext_stub

    if extra_mocks:
        mods.update(extra_mocks)

    with mock.patch.dict(sys.modules, mods):
        compat_spec = importlib.util.spec_from_file_location(
            "deep_extract._test_compat_v4", str(_DEEP / "ida_compat.py")
        )
        compat_mod = importlib.util.module_from_spec(compat_spec)
        compat_spec.loader.exec_module(compat_mod)
        mods["deep_extract.ida_compat"] = compat_mod

        with mock.patch.dict(sys.modules, {"deep_extract.ida_compat": compat_mod}):
            spec = importlib.util.spec_from_file_location(
                "deep_extract._test_pe_metadata_v4", str(_DEEP / "pe_metadata.py")
            )
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            mod.get_raw_long_function_name = lambda n: (n, n)
            mod.get_extended_function_signature = lambda ea: ""
            return mod, compat_mod


def _build_ida_pe64_valobj(
    *,
    pe_image_base: int = 0x180000000,
    machine: int = 0x8664,
    subsystem: int = 3,
    data_dirs: dict | None = None,
) -> bytes:
    """Build IDA 9.5's exact 248-byte packed `peheader_t` layout for PE32+."""
    buf = bytearray(248)
    buf[0:4] = b"PE\x00\x00"
    struct.pack_into("<H", buf, 4, machine)
    struct.pack_into("<H", buf, 6, 3)  # NumberOfSections
    struct.pack_into("<H", buf, 20, 0xF0)  # SizeOfOptionalHeader (240)
    struct.pack_into("<H", buf, 22, 0x2022)  # Characteristics
    # Optional header (starts at 24)
    struct.pack_into("<H", buf, 24, 0x20B)  # PE32+ magic
    struct.pack_into("<Q", buf, 48, pe_image_base)  # ImageBase
    struct.pack_into("<I", buf, 56, 0x1000)  # SectionAlignment
    struct.pack_into("<I", buf, 60, 0x200)   # FileAlignment
    struct.pack_into("<I", buf, 80, 0x90000) # SizeOfImage
    struct.pack_into("<I", buf, 84, 0x400)   # SizeOfHeaders
    struct.pack_into("<H", buf, 92, subsystem)
    struct.pack_into("<H", buf, 94, 0x4160)  # DllCharacteristics
    # IDA's 248-byte peheader_t packs stack/heap sizes as 4x uint32 at 96..112
    struct.pack_into("<IIII", buf, 96, 0x100000, 0x1000, 0x100000, 0x1000)
    struct.pack_into("<I", buf, 112, 0)   # LoaderFlags
    struct.pack_into("<I", buf, 116, 16)  # NumberOfRvaAndSizes
    for idx, (rva, sz) in (data_dirs or {}).items():
        struct.pack_into("<II", buf, 120 + idx * 8, rva, sz)
    return bytes(buf)


# ---------------------------------------------------------------------------
# 1. Static TLS Directory with AddressOfCallBacks == 0
# ---------------------------------------------------------------------------

def test_static_tls_directory_populated_when_callbacks_zero():
    pe_meta, _ = _load_pe_metadata()
    pe_base = 0x140000000
    ida_base = 0x180000000  # Deliberately rebased!
    pe_meta.ida_nalt.get_imagebase = lambda: ida_base

    dd = [types.SimpleNamespace(VirtualAddress=0, Size=0) for _ in range(16)]
    dd[9] = types.SimpleNamespace(VirtualAddress=0x5CF08, Size=40)

    tls_struct = types.SimpleNamespace(
        StartAddressOfRawData=pe_base + 0x79000,
        EndAddressOfRawData=pe_base + 0x79048,
        AddressOfIndex=pe_base + 0x76210,
        AddressOfCallBacks=0,
        SizeOfZeroFill=0,
        Characteristics=0x00400000,
    )
    fake_pe = types.SimpleNamespace(
        OPTIONAL_HEADER=types.SimpleNamespace(ImageBase=pe_base, DATA_DIRECTORY=dd),
        DIRECTORY_ENTRY_TLS=types.SimpleNamespace(struct=tls_struct),
    )

    # Existing tls_callbacks remains empty when AddressOfCallBacks == 0
    assert pe_meta._extract_tls_callbacks_metadata(fake_pe) == []

    # New extract_tls_directory_metadata populates full rebased EAs
    tls_dir = pe_meta.extract_tls_directory_metadata(fake_pe, ida_image_base=ida_base)
    assert tls_dir["present"] is True
    assert tls_dir["directory_rva"] == "0x5CF08"
    assert tls_dir["directory_size"] == 40
    assert tls_dir["start_address_of_raw_data_ea"] == "0x180079000"
    assert tls_dir["end_address_of_raw_data_ea"] == "0x180079048"
    assert tls_dir["address_of_index_ea"] == "0x180076210"
    assert tls_dir["address_of_callbacks_ea"] is None
    assert tls_dir["size_of_zero_fill"] == 0
    assert tls_dir["characteristics"] == "0x00400000"


# ---------------------------------------------------------------------------
# 2. Delay-Load .didat Slot EAs & combine_imports Exact-EA Matching
# ---------------------------------------------------------------------------

def test_delay_load_imports_populate_non_null_rebased_iat_ea():
    from deep_extract.imports_globals_helpers import combine_imports

    pe_meta, _ = _load_pe_metadata()
    pe_base = 0x180000000
    ida_base = 0x200000000  # ASLR-rebased
    pe_meta.ida_nalt.get_imagebase = lambda: ida_base

    fake_pe = types.SimpleNamespace(
        OPTIONAL_HEADER=types.SimpleNamespace(ImageBase=pe_base),
        DIRECTORY_ENTRY_DELAY_IMPORT=[
            types.SimpleNamespace(
                dll=b"CRYPT32.dll",
                imports=[
                    types.SimpleNamespace(
                        name=b"CryptDecodeObjectEx",
                        ordinal=None,
                        address=pe_base + 0x121000,
                    ),
                    types.SimpleNamespace(
                        name=None,
                        ordinal=42,
                        address=pe_base + 0x121008,
                    ),
                ],
            ),
        ],
    )

    rt = pe_meta.extract_runtime_info(fake_pe)
    delay_mods = rt["delay_load_imports"]
    assert len(delay_mods) == 1
    fns = delay_mods[0]["functions"]
    assert fns[0]["address"] == "0x200121000"
    assert fns[0]["is_delay_loaded"] is True
    assert fns[1]["address"] == "0x200121008"
    assert fns[1]["mangled_name"] == "ord_42"
    assert fns[1]["ordinal"] == 42

    # Regular imports already contains one slot (missing ordinal/raw_module_name),
    # while the ordinal delay-load slot is NOT in regular_imports.
    regular = [
        {
            "module_name": "CRYPT32.dll",
            "raw_module_name": "",
            "is_api_set": False,
            "functions": [
                {
                    "address": "0x200121000",
                    "mangled_name": "CryptDecodeObjectEx",
                    "function_name": "CryptDecodeObjectEx",
                    "function_signature_extended": "CryptDecodeObjectEx",
                    "ordinal": None,
                    "is_delay_loaded": False,
                },
            ],
        }
    ]
    combined = combine_imports(
        regular,
        delay_mods,
        delay_import_addresses={0x200121000, 0x200121008},
    )
    rows = flatten_imports_rows(combined)
    assert len(rows) == 2

    # Insert into a v4 imports table and verify zero delay-load NULL iat_ea rows
    conn = sqlite3.connect(":memory:")
    conn.execute(
        f"CREATE TABLE imports ({', '.join(schema.get_expected_schema()['imports'])})"
    )
    conn.executemany(
        "INSERT OR IGNORE INTO imports ("
        "module_name, raw_module_name, is_api_set, is_delay_loaded, "
        "function_name, mangled_name, ordinal, iat_ea, function_signature_extended"
        ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        rows,
    )
    null_count = conn.execute(
        "SELECT COUNT(*) FROM imports WHERE is_delay_loaded = 1 AND iat_ea IS NULL"
    ).fetchone()[0]
    assert null_count == 0
    eas = {
        r[0]
        for r in conn.execute(
            "SELECT iat_ea FROM imports WHERE is_delay_loaded = 1"
        ).fetchall()
    }
    assert eas == {0x200121000, 0x200121008}
    # raw_module_name was backfilled on matched module
    raw_mods = {
        r[0] for r in conn.execute("SELECT raw_module_name FROM imports").fetchall()
    }
    assert raw_mods == {"CRYPT32.dll"}
    conn.close()


# ---------------------------------------------------------------------------
# 3. Bare-.i64 Unloaded Header Fallback via `$ PE header` Netnode
# ---------------------------------------------------------------------------

def test_bare_i64_netnode_fallback_recovers_header_load_config_and_tls():
    pe_meta, compat_mod = _load_pe_metadata()
    pe_base = 0x180000000
    ida_base = 0x180000000
    tls_rva = 0x5CF08
    lc_rva = 0x4B880
    pe_meta.ida_nalt.get_imagebase = lambda: ida_base

    # Construct 248-byte IDA PE64 `$ PE header` netnode payload
    valobj = _build_ida_pe64_valobj(
        pe_image_base=pe_base,
        machine=0x8664,
        subsystem=3,
        data_dirs={
            9: (tls_rva, 40),
            10: (lc_rva, 0x148),
        },
    )

    class _FakeNetnode:
        def __init__(self, name):
            self._name = name

        def valobj(self):
            return valobj if self._name == "$ PE header" else None

    pe_meta.ida_netnode.netnode = _FakeNetnode

    # Construct memory regions in IDB:
    # - Header at ida_base is UNLOADED (returns None)
    # - TLS directory at ida_base + tls_rva has AddressOfCallBacks == 0
    # - LoadConfig at ida_base + lc_rva has SecurityCookie & GuardCFCheckFunctionPointer
    tls_bytes = struct.pack(
        "<QQQQII",
        pe_base + 0x79000,  # StartAddressOfRawData
        pe_base + 0x79048,  # EndAddressOfRawData
        pe_base + 0x76210,  # AddressOfIndex
        0,                  # AddressOfCallBacks == 0
        16,                 # SizeOfZeroFill
        0x00400000,         # Characteristics
    )
    lc_buf = bytearray(0x148)
    struct.pack_into("<I", lc_buf, 0, 0x148)
    struct.pack_into("<Q", lc_buf, 0x58, pe_base + 0x70010)  # SecurityCookie
    struct.pack_into("<Q", lc_buf, 0x70, pe_base + 0x4B900)  # GuardCFCheckFunctionPointer

    mem = {
        ida_base + tls_rva: tls_bytes,
        ida_base + lc_rva: bytes(lc_buf),
    }

    def fake_is_loaded(ea):
        for start, data in mem.items():
            if start <= ea < start + len(data):
                return True
        return False

    def fake_get_bytes(ea, size):
        for start, data in mem.items():
            if start <= ea and ea + size <= start + len(data):
                off = ea - start
                return data[off : off + size]
        return None  # Header at ida_base is unloaded!

    pe_meta.ida_bytes.is_loaded = fake_is_loaded
    pe_meta.ida_bytes.get_bytes = fake_get_bytes
    pe_meta.ida_name.get_name_ea = lambda _from, _name: _BADADDR

    compat_mod.iter_segments = lambda: iter([
        compat_mod.SegInfo(
            start_ea=ida_base + 0x1000,
            end_ea=ida_base + 0x48000,
            perm=5,
            type=2,
            name=".text",
            sclass="CODE",
            is_64bit=True,
        ),
        compat_mod.SegInfo(
            start_ea=ida_base + 0x48000,
            end_ea=ida_base + 0x80000,
            perm=6,
            type=3,
            name=".data",
            sclass="DATA",
            is_64bit=True,
        ),
    ])

    # 1. Reconstructed pe_header_blob is a valid PE32+ header
    hdr = pe_meta._get_pe_header_bytes_from_idb(ida_base)
    assert hdr is not None
    assert hdr[:2] == b"MZ"
    e_lfanew = struct.unpack_from("<I", hdr, 0x3C)[0]
    assert hdr[e_lfanew : e_lfanew + 4] == b"PE\x00\x00"
    assert struct.unpack_from("<H", hdr, e_lfanew + 24)[0] == 0x20B

    # 2. extract_pe_header_info(None) recovers bases, blob, and all 16 data_directories
    hdr_info = pe_meta.extract_pe_header_info(None, ida_image_base=ida_base)
    assert hdr_info["pe_image_base"] == pe_base
    assert hdr_info["ida_image_base"] == ida_base
    assert hdr_info["pe_header_blob"] == hdr
    dd = hdr_info["data_directories"]
    assert dd["machine"] == 0x8664
    assert dd["subsystem"] == 3
    assert len(dd["directories"]) == 16
    assert dd["directories"][9]["rva"] == tls_rva
    assert dd["directories"][9]["size"] == 40
    assert dd["directories"][10]["rva"] == lc_rva

    # 3. _read_load_config_from_idb recovers SecurityCookie + CFG ptr despite unloaded HEADER
    lc = pe_meta._read_load_config_from_idb(ida_base)
    assert lc["security_cookie"] == ida_base + 0x70010
    assert lc["guard_cf_check_function_pointer"] == ida_base + 0x4B900

    # 4. extract_tls_directory_metadata(None) recovers static TLS directory
    tls_dir = pe_meta.extract_tls_directory_metadata(None, ida_image_base=ida_base)
    assert tls_dir["present"] is True
    assert tls_dir["directory_rva"] == f"0x{tls_rva:X}"
    assert tls_dir["start_address_of_raw_data_ea"] == "0x180079000"
    assert tls_dir["end_address_of_raw_data_ea"] == "0x180079048"
    assert tls_dir["address_of_index_ea"] == "0x180076210"
    assert tls_dir["address_of_callbacks_ea"] is None
    assert tls_dir["size_of_zero_fill"] == 16
    assert tls_dir["characteristics"] == "0x00400000"


# ---------------------------------------------------------------------------
# 4. Segments Table: .bss Unloaded Tail Must Be 0x00-Filled (Never 0xFF)
# ---------------------------------------------------------------------------

def test_segments_bss_unloaded_tail_zero_filled_and_abssym_excluded():
    pe_meta, compat_mod = _load_pe_metadata()
    ida_base = 0x180000000

    # .data segment: first 0x120 bytes loaded, remaining 0x2EE0 bytes unloaded .bss!
    # Simulate IDA 9.5's GMB_READALL quirk where get_bytes() returns 0xFF for unloaded bytes!
    data_start = ida_base + 0x65000
    data_size = 0x3000
    loaded_len = 0x120
    loaded_prefix = bytes((i * 7) & 0xFF for i in range(loaded_len))

    def fake_is_loaded(ea):
        return data_start <= ea < data_start + loaded_len

    def fake_get_bytes(ea, size):
        # Deliberately return 0xFF for unloaded bytes (matching real IDA 9.5 GMB_READALL!)
        buf = bytearray(b"\xff" * size)
        for i in range(size):
            addr = ea + i
            if data_start <= addr < data_start + loaded_len:
                buf[i] = loaded_prefix[addr - data_start]
        return bytes(buf)

    pe_meta.ida_bytes.is_loaded = fake_is_loaded
    pe_meta.ida_bytes.get_bytes = fake_get_bytes
    # Ensure get_bytes_and_mask is NOT set to test the is_loaded fallback path
    if hasattr(pe_meta.ida_bytes, "get_bytes_and_mask"):
        delattr(pe_meta.ida_bytes, "get_bytes_and_mask")

    compat_mod.iter_segments = lambda: iter([
        compat_mod.SegInfo(
            start_ea=data_start,
            end_ea=data_start + data_size,
            perm=6,
            type=3,  # SEG_DATA
            name=".data",
            sclass="DATA",
            is_64bit=True,
        ),
        compat_mod.SegInfo(
            start_ea=ida_base + 0x90000,
            end_ea=ida_base + 0x90100,
            perm=0,
            type=10,  # SEG_ABSSYM -> MUST be excluded!
            name="abs",
            sclass="ABSSYM",
            is_64bit=True,
        ),
    ])

    rows = pe_meta.extract_segments_rows()
    assert len(rows) == 1
    seg_index, name, start_ea, end_ea, vsize, perm, seg_type, comp, blob = rows[0]
    assert seg_index == 0
    assert name == ".data"
    assert start_ea == data_start
    assert end_ea == data_start + data_size
    assert vsize == data_size
    assert perm == 6
    assert seg_type == 3
    assert comp == "zlib"

    raw = zlib.decompress(blob)
    assert len(raw) == data_size
    assert raw[:loaded_len] == loaded_prefix
    assert raw[loaded_len:] == b"\x00" * (data_size - loaded_len)
    assert b"\xff\xff\xff\xff" not in raw[loaded_len:]


# ---------------------------------------------------------------------------
# 5. Additional Edge Cases (pe_object header cap, PE32 netnode, pefile parse,
#    _tls_used symbol fallback, get_bytes_and_mask bit-order, kernel int64)
# ---------------------------------------------------------------------------

def test_pe_header_info_from_pe_object_caps_at_min_size_of_headers_and_first_section():
    pe_meta, _ = _load_pe_metadata()
    pe_base = 0x140000000
    ida_base = 0x180000000
    pe_meta.ida_nalt.get_imagebase = lambda: ida_base

    dd = [types.SimpleNamespace(VirtualAddress=0, Size=0) for _ in range(16)]
    dd[13] = types.SimpleNamespace(VirtualAddress=0x120000, Size=0x100)
    raw_file = b"MZ" + b"\xAB" * 0x2000

    fake_pe = types.SimpleNamespace(
        __data__=raw_file,
        FILE_HEADER=types.SimpleNamespace(Machine=0x8664),
        OPTIONAL_HEADER=types.SimpleNamespace(
            ImageBase=pe_base,
            SizeOfHeaders=0x400,
            Subsystem=1,  # IMAGE_SUBSYSTEM_NATIVE
            Magic=0x20B,
            DATA_DIRECTORY=dd,
        ),
        sections=[
            types.SimpleNamespace(VirtualAddress=0x1000),
            types.SimpleNamespace(VirtualAddress=0x5000),
        ],
    )
    info = pe_meta.extract_pe_header_info(fake_pe, ida_image_base=ida_base)
    assert info["pe_image_base"] == pe_base
    assert info["ida_image_base"] == ida_base
    assert len(info["pe_header_blob"]) == 0x400  # min(0x2002, 0x400, 0x1000)
    assert info["pe_header_blob"] == raw_file[:0x400]
    assert info["data_directories"]["machine"] == 0x8664
    assert info["data_directories"]["subsystem"] == 1
    assert len(info["data_directories"]["directories"]) == 16
    assert info["data_directories"]["directories"][13]["name"] == "IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"
    assert info["data_directories"]["directories"][13]["rva"] == 0x120000


def test_reconstructed_netnode_pe64_header_is_parseable_by_pefile():
    pe_meta, compat_mod = _load_pe_metadata()
    pe_base = 0x180000000
    ida_base = 0x180000000
    valobj = _build_ida_pe64_valobj(
        pe_image_base=pe_base,
        machine=0x8664,
        subsystem=3,
        data_dirs={9: (0x4B9C8, 40), 10: (0x4B880, 0x148)},
    )

    class _FakeNetnode:
        def __init__(self, name):
            self._name = name

        def valobj(self):
            return valobj

    pe_meta.ida_netnode.netnode = _FakeNetnode
    pe_meta.ida_bytes.is_loaded = lambda ea: False
    pe_meta.ida_bytes.get_bytes = lambda ea, sz: b"\xff" * sz
    compat_mod.iter_segments = lambda: iter([
        compat_mod.SegInfo(ida_base + 0x1000, ida_base + 0x48000, 5, 2, ".text", "CODE", True),
    ])

    hdr = pe_meta._get_pe_header_bytes_from_idb(ida_base)
    assert hdr is not None
    # Verify bundled pefile parses the reconstructed header cleanly
    deps_dir = str(_DEEP / "deps")
    sys.path.insert(0, deps_dir)
    try:
        import pefile
        pe = pefile.PE(data=hdr, fast_load=True)
        try:
            assert pe.FILE_HEADER.Machine == 0x8664
            assert pe.OPTIONAL_HEADER.ImageBase == pe_base
            assert pe.OPTIONAL_HEADER.Subsystem == 3
            assert pe.OPTIONAL_HEADER.DATA_DIRECTORY[9].VirtualAddress == 0x4B9C8
            assert pe.OPTIONAL_HEADER.DATA_DIRECTORY[9].Size == 40
            assert pe.OPTIONAL_HEADER.DATA_DIRECTORY[10].VirtualAddress == 0x4B880
        finally:
            pe.close()
    finally:
        if sys.path and sys.path[0] == deps_dir:
            sys.path.pop(0)


def test_bare_i64_tls_directory_falls_back_to_tls_used_symbol():
    pe_meta, compat_mod = _load_pe_metadata()
    ida_base = 0x180000000
    tls_rva = 0x61000
    tls_ea = ida_base + tls_rva
    pe_meta.ida_nalt.get_imagebase = lambda: ida_base
    pe_meta.ida_netnode.netnode = lambda name: types.SimpleNamespace(valobj=lambda: None)
    compat_mod.iter_segments = lambda: iter([])

    tls_bytes = struct.pack(
        "<QQQQII",
        ida_base + 0x70000,
        ida_base + 0x70080,
        ida_base + 0x69000,
        0,
        0,
        0x00500000,
    )
    pe_meta.ida_name.get_name_ea = lambda _from, sym: tls_ea if sym == "_tls_used" else _BADADDR
    pe_meta.ida_bytes.is_loaded = lambda ea: tls_ea <= ea < tls_ea + len(tls_bytes)
    pe_meta.ida_bytes.get_bytes = lambda ea, sz: tls_bytes[:sz] if ea == tls_ea else None

    tls_dir = pe_meta.extract_tls_directory_metadata(None, ida_image_base=ida_base)
    assert tls_dir["present"] is True
    assert tls_dir["directory_rva"] == f"0x{tls_rva:X}"
    assert tls_dir["address_of_index_ea"] == "0x180069000"
    assert tls_dir["address_of_callbacks_ea"] is None
    assert tls_dir["characteristics"] == "0x00500000"


def test_combine_imports_preserves_distinct_regular_and_delay_load_slots():
    from deep_extract.imports_globals_helpers import combine_imports

    regular = [
        {
            "module_name": "CRYPT32.dll",
            "raw_module_name": "CRYPT32.dll",
            "is_api_set": False,
            "functions": [
                {
                    "address": "0x180050000",
                    "mangled_name": "CertCloseStore",
                    "function_name": "CertCloseStore",
                    "ordinal": None,
                    "is_delay_loaded": False,
                },
            ],
        }
    ]
    delay = [
        {
            "module_name": "CRYPT32.dll",
            "raw_module_name": "CRYPT32.dll",
            "is_api_set": False,
            "functions": [
                {
                    "address": "0x180121020",
                    "mangled_name": "CertCloseStore",
                    "function_name": "CertCloseStore",
                    "ordinal": None,
                    "is_delay_loaded": True,
                },
            ],
        }
    ]
    combined = combine_imports(regular, delay, delay_import_addresses={0x180121020})
    fns = combined[0]["functions"]
    assert len(fns) == 2
    by_addr = {f["address"]: f["is_delay_loaded"] for f in fns}
    assert by_addr == {"0x180050000": False, "0x180121020": True}


def test_segments_get_bytes_and_mask_non_aligned_bss_zero_filled():
    pe_meta, _ = _load_pe_metadata()
    # 13 loaded bytes, 19 unloaded bytes (total 32 bytes) with 0xFF garbage in unloaded tail
    loaded = bytes(range(1, 14))
    raw_with_ff = loaded + (b"\xff" * 19)
    # LSB-first bitmask: bits 0..12 set => byte 0 = 0xFF, byte 1 = 0x1F (5 bits), byte 2..3 = 0x00
    mask = bytes([0xFF, 0x1F, 0x00, 0x00])
    pe_meta.ida_bytes.get_bytes_and_mask = lambda ea, sz: (raw_with_ff[:sz], mask)

    out = pe_meta._read_segment_bytes_zero_filled(0x180065000, 0x180065000 + 32)
    assert len(out) == 32
    assert out[:13] == loaded
    assert out[13:] == b"\x00" * 19


def test_to_sqlite_int64_handles_kernel_va_without_overflow():
    pe_meta, _ = _load_pe_metadata()
    kernel_base = 0xFFFFF80001000000
    user_base = 0x180000000
    wrapped = pe_meta._to_sqlite_int64(kernel_base)
    assert wrapped < 0
    assert (wrapped & 0xFFFFFFFFFFFFFFFF) == kernel_base
    assert pe_meta._to_sqlite_int64(user_base) == user_base

    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE t (base INTEGER)")
    conn.execute("INSERT INTO t VALUES (?)", (wrapped,))
    stored = conn.execute("SELECT base FROM t").fetchone()[0]
    assert (stored & 0xFFFFFFFFFFFFFFFF) == kernel_base
    conn.close()


def test_high_image_base_ea_inserts_are_wrapped_at_all_db_sites():
    """Regression gate for hvix64.exe (ImageBase 0xFFFFF80000000000):
    every EA-bearing INSERT site in pe_context_extractor must route values
    through _to_sqlite_int64, else SQLite raises OverflowError and the
    whole file extraction rolls back. The imports iat_ea and segments
    start/end_ea sites were already wrapped; this test fails if the
    functions (function_address/function_end_address) or globals (ea)
    sites lose their wrap.

    Fails-Before / Passes-After: before the fix, the functions-site and
    globals-site assertions fail (raw func.start_ea / raw ea).
    """
    source = (_DEEP / "pe_context_extractor.py").read_text(encoding="utf-8")

    # functions insert site: dict construction in _process_single_function.
    assert "'function_address': _pe_metadata_mod._to_sqlite_int64(func.start_ea)," in source, (
        "functions.function_address must be wrapped with _to_sqlite_int64 "
        "(high-ImageBase images overflow the signed SQLite INTEGER domain)"
    )
    assert "'function_end_address': _pe_metadata_mod._to_sqlite_int64(func.end_ea)," in source, (
        "functions.function_end_address must be wrapped with _to_sqlite_int64"
    )

    # globals insert site: global_rows tuple construction.
    assert "_pe_metadata_mod._to_sqlite_int64(ea)," in source, (
        "globals.ea must be wrapped with _to_sqlite_int64"
    )

    # imports + segments sites (pre-existing wraps; guards against removal).
    assert "_pe_metadata_mod._to_sqlite_int64(r[7])," in source, (
        "imports.iat_ea wrap must not be removed"
    )

    # End-to-end: a wrapped hvix64-style EA inserts into a real SQLite table.
    pe_meta, _ = _load_pe_metadata()
    hvix_base = 0xFFFFF80000000000
    func_ea = hvix_base + 0x3A64F0
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE functions (function_address INTEGER, function_end_address INTEGER)")
    conn.execute(
        "INSERT INTO functions VALUES (?, ?)",
        (pe_meta._to_sqlite_int64(func_ea), pe_meta._to_sqlite_int64(func_ea + 0x100)),
    )
    row = conn.execute("SELECT function_address, function_end_address FROM functions").fetchone()
    assert (row[0] & 0xFFFFFFFFFFFFFFFF) == func_ea
    assert (row[1] & 0xFFFFFFFFFFFFFFFF) == func_ea + 0x100
    # Size arithmetic survives the wrap: wrapped_end - wrapped_start == raw diff.
    assert row[1] - row[0] == 0x100
    conn.close()
