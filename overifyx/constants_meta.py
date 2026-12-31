

from .deps import List, Tuple

# ─── METADATA ────────────────────────────────────────────────────────────────
TOOL_NAME = "OVerifyX"
VERSION   = "2.0.0"
DEV       = "khaled.s.haddad"
SITE      = "owlsec.org"
YEAR      = "2026"

ALGORITHMS = ["MD5", "SHA1", "SHA224", "SHA256", "SHA384", "SHA512",
              "SHA3-256", "SHA3-512", "BLAKE2b", "BLAKE2s", "CRC32"]

# a hash of this many digits can come from any of these
ALGO_LENGTHS = {
    8:   ["CRC32"],
    32:  ["MD5"],
    40:  ["SHA1"],
    56:  ["SHA224"],
    64:  ["SHA256", "SHA3-256", "BLAKE2s"],
    96:  ["SHA384"],
    128: ["SHA512", "SHA3-512", "BLAKE2b"],
}

HASH_ALGO_MAP = {
    "MD5":      "md5",
    "SHA1":     "sha1",
    "SHA224":   "sha224",
    "SHA256":   "sha256",
    "SHA384":   "sha384",
    "SHA512":   "sha512",
    "SHA3-256": "sha3_256",
    "SHA3-512": "sha3_512",
    "BLAKE2b":  "blake2b",
    "BLAKE2s":  "blake2s",
}

MAGIC_SIGNATURES: List[Tuple[bytes, int, str]] = [
    (b"\x89PNG\r\n\x1a\n",     0,  "PNG Image"),
    (b"\xff\xd8\xff",           0,  "JPEG Image"),
    (b"GIF87a",                 0,  "GIF Image"),
    (b"GIF89a",                 0,  "GIF Image"),
    (b"BM",                     0,  "BMP Image"),
    (b"\x00\x00\x01\x00",       0,  "ICO File"),
    (b"RIFF",                   0,  "RIFF Container (WAV/AVI)"),
    (b"\x1f\x8b",               0,  "Gzip Archive"),
    (b"PK\x03\x04",             0,  "ZIP / JAR / APK / DOCX"),
    (b"PK\x05\x06",             0,  "ZIP (empty)"),
    (b"Rar!\x1a\x07",           0,  "RAR Archive"),
    (b"\xfd7zXZ\x00",           0,  "XZ Archive"),
    (b"7z\xbc\xaf'\x1c",        0,  "7-Zip Archive"),
    (b"\x42\x5a\x68",           0,  "Bzip2 Archive"),
    (b"%PDF",                   0,  "PDF Document"),
    (b"\xd0\xcf\x11\xe0",       0,  "MS Office (OLE2)"),
    (b"\x7fELF",                0,  "ELF Executable"),
    (b"MZ",                     0,  "PE Executable (Windows)"),
    (b"#!",                     0,  "Script (shebang)"),
    (b"\xca\xfe\xba\xbe",       0,  "Java Class / Mach-O FAT"),
    (b"OggS",                   0,  "OGG Audio"),
    (b"fLaC",                   0,  "FLAC Audio"),
    (b"ID3",                    0,  "MP3 Audio"),
    (b"ftyp",                   4,  "MP4 / MOV Video"),
    (b"\x1aE\xdf\xa3",          0,  "MKV / WebM Video"),
    (b"SQLite format 3",         0,  "SQLite Database"),
    (b"-----BEGIN",             0,  "PEM Certificate / Key"),
    (b"\x30\x82",               0,  "DER Certificate"),
    (b"dex\n",                  0,  "Android DEX"),
    (b"\xcf\xfa\xed\xfe",       0,  "Mach-O 64-bit"),
    (b"\xce\xfa\xed\xfe",       0,  "Mach-O 32-bit"),
]

ASCII_OWL = """\
     /\\___/\\
    ( o   o )
    (  =^=  )
     )     (
    (_______)"""
