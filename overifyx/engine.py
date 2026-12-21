

from .deps import Dict, List, Optional, datetime, hashlib, math, mimetypes, os, stat, threading, zlib
from .constants_meta import HASH_ALGO_MAP, MAGIC_SIGNATURES

# ─── ENGINE FUNCTIONS ────────────────────────────────────────────────────────

def compute_hash(filepath: str, algorithm: str,
                 progress_cb=None, stop_event: threading.Event = None) -> Optional[str]:
    if algorithm == "CRC32":
        return _compute_crc32(filepath, progress_cb)
    key = HASH_ALGO_MAP.get(algorithm.upper())
    if not key:
        return None
    try:
        hasher    = hashlib.new(key)
        filesize  = os.path.getsize(filepath)
        processed = 0
        block     = 131072
        with open(filepath, "rb") as f:
            while True:
                if stop_event and stop_event.is_set():
                    return None
                buf = f.read(block)
                if not buf:
                    break
                hasher.update(buf)
                processed += len(buf)
                if progress_cb and filesize > 0:
                    progress_cb(processed / filesize * 100)
        return hasher.hexdigest()
    except Exception:
        return None

def _compute_crc32(filepath: str, progress_cb=None) -> Optional[str]:
    try:
        filesize  = os.path.getsize(filepath)
        processed = 0
        crc       = 0
        block     = 131072
        with open(filepath, "rb") as f:
            while True:
                buf = f.read(block)
                if not buf:
                    break
                crc        = zlib.crc32(buf, crc) & 0xFFFFFFFF
                processed += len(buf)
                if progress_cb and filesize > 0:
                    progress_cb(processed / filesize * 100)
        return format(crc, "08x")
    except Exception:
        return None

def compute_all_hashes(filepath: str, algos: List[str],
                       progress_cb=None, algo_cb=None,
                       stop_event: threading.Event = None) -> Dict[str, str]:
    results: Dict[str, str] = {}
    n = len(algos)
    for i, algo in enumerate(algos):
        if stop_event and stop_event.is_set():
            break
        if algo_cb:
            algo_cb(algo)
        def _prog(pct, _i=i, _n=n):
            if progress_cb:
                progress_cb((_i / _n + pct / (_n * 100)) * 100)
        h = compute_hash(filepath, algo, _prog, stop_event)
        results[algo] = h or "ERROR"
    return results

def file_meta(filepath: str) -> Dict:
    try:
        s    = os.stat(filepath)
        mime = mimetypes.guess_type(filepath)[0] or "application/octet-stream"
        perm = oct(stat.S_IMODE(s.st_mode))
        return {
            "name":     os.path.basename(filepath),
            "path":     os.path.abspath(filepath),
            "size":     s.st_size,
            "modified": datetime.fromtimestamp(s.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
            "created":  datetime.fromtimestamp(s.st_ctime).strftime("%Y-%m-%d %H:%M:%S"),
            "accessed": datetime.fromtimestamp(s.st_atime).strftime("%Y-%m-%d %H:%M:%S"),
            "ext":      os.path.splitext(filepath)[1].lower() or "(none)",
            "mime":     mime,
            "permissions": perm,
            "inode":    s.st_ino,
            "links":    s.st_nlink,
        }
    except Exception:
        return {}

def detect_file_type(filepath: str) -> str:
    try:
        with open(filepath, "rb") as f:
            header = f.read(32)
        for sig, offset, label in MAGIC_SIGNATURES:
            if header[offset:offset + len(sig)] == sig:
                return label
    except Exception:
        pass
    mime = mimetypes.guess_type(filepath)[0]
    if mime:
        return mime
    return "Unknown / Binary"

def detect_algo(ref: str) -> Optional[str]:
    h = ref.strip().lower()
    l = len(h)
    return {
        8:   "CRC32",
        32:  "MD5",
        40:  "SHA1",
        56:  "SHA224",
        64:  "SHA256",
        96:  "SHA384",
        128: "SHA512",
    }.get(l)

def human_size(n: int) -> str:
    if n < 0:
        return "—"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024.0:
            return f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{n:.1f} PB"

def compute_entropy(filepath: str) -> Optional[float]:
    try:
        counts = [0] * 256
        total  = 0
        with open(filepath, "rb") as f:
            while True:
                buf = f.read(65536)
                if not buf:
                    break
                for b in buf:
                    counts[b] += 1
                    total += 1
        if total == 0:
            return 0.0
        ent = 0.0
        for c in counts:
            if c > 0:
                p    = c / total
                ent -= p * math.log2(p)
        return round(ent, 4)
    except Exception:
        return None

def read_hex_dump(filepath: str, max_bytes: int = 4096) -> str:
    try:
        with open(filepath, "rb") as f:
            data = f.read(max_bytes)
        lines = []
        for i in range(0, len(data), 16):
            chunk  = data[i:i+16]
            hex_p  = " ".join(f"{b:02x}" for b in chunk)
            asc_p  = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            lines.append(f"{i:08x}  {hex_p:<47}  |{asc_p}|")
        if len(data) == max_bytes:
            lines.append(f"... (showing first {human_size(max_bytes)})")
        return "\n".join(lines)
    except Exception as e:
        return f"Error reading file: {e}"

def compare_files(path_a: str, path_b: str) -> Dict:
    ha = compute_hash(path_a, "SHA256")
    hb = compute_hash(path_b, "SHA256")
    ma = file_meta(path_a)
    mb = file_meta(path_b)
    return {
        "identical":   ha == hb and ha is not None,
        "sha256_a":    ha or "ERROR",
        "sha256_b":    hb or "ERROR",
        "size_a":      ma.get("size", 0),
        "size_b":      mb.get("size", 0),
        "size_match":  ma.get("size") == mb.get("size"),
        "name_a":      ma.get("name", "?"),
        "name_b":      mb.get("name", "?"),
    }
