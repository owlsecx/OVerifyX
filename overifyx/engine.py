

from .deps import Counter, Dict, List, Optional, Tuple, datetime, hashlib, math, mimetypes, os, stat, threading, zlib
from .constants_meta import ALGO_LENGTHS, HASH_ALGO_MAP, MAGIC_SIGNATURES

# ─── ENGINE FUNCTIONS ────────────────────────────────────────────────────────

def compute_hash(filepath: str, algorithm: str,
                 progress_cb=None, stop_event: threading.Event = None) -> Optional[str]:
    if not os.path.isfile(filepath):        # a device or a pipe has no end
        return None
    if algorithm.upper() == "CRC32":
        return _compute_crc32(filepath, progress_cb, stop_event)
    key = next((v for k, v in HASH_ALGO_MAP.items() if k.upper() == algorithm.upper()), None)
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

def _compute_crc32(filepath: str, progress_cb=None, stop_event: threading.Event = None) -> Optional[str]:
    try:
        filesize  = os.path.getsize(filepath)
        processed = 0
        crc       = 0
        block     = 131072
        with open(filepath, "rb") as f:
            while True:
                if stop_event and stop_event.is_set():
                    return None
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
        if h is None and stop_event and stop_event.is_set():
            break                           # stopped in the middle: no result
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

def clean_ref(ref: str) -> str:
    """The hash itself from a pasted line such as "HASH  file" or "0xHASH"."""
    parts = ref.split()
    ref = parts[0].lower() if parts else ""
    return ref[2:] if ref.startswith("0x") else ref

def detect_algo(ref: str) -> List[str]:
    """Every algorithm that a hash of this form can come from."""
    ref = clean_ref(ref)
    return ALGO_LENGTHS.get(len(ref), []) if not ref.strip("0123456789abcdef") else []

def judge(hashes: Dict[str, str], ref: str) -> Tuple[str, str]:
    """(verdict, algorithm): match, mismatch, error (the file could not be read)
    or noref (nothing to compare)."""
    ref = clean_ref(ref)
    names = detect_algo(ref)
    for name in names:
        if hashes.get(name, "").lower() == ref:
            return "match", name
    if not names:
        return "noref", ""
    got = [n for n in names if n in hashes]
    if any(hashes[n] == "ERROR" for n in got):
        return "error", got[0]
    if len(got) < len(names):
        return "noref", ""
    return "mismatch", " / ".join(names)

def batch_files(folder: str, recursive: bool, exts: str) -> Tuple[List[str], List[str]]:
    """Regular files below a folder, and what could not be opened. Endings may
    be written ".py", "py" or "*.py"."""
    want = {"." + e.lower().lstrip("*").lstrip(".") for e in exts.replace(",", " ").split() if e.strip("*. ")}
    files: List[str] = []
    problems: List[str] = []
    for root, dirs, names in os.walk(folder, onerror=lambda e: problems.append(f"{e.filename}: {e.strerror}")):
        if not recursive:
            dirs.clear()
        dirs.sort()
        for name in sorted(names):
            path = os.path.join(root, name)
            if os.path.isfile(path) and (not want or os.path.splitext(name)[1].lower() in want):
                files.append(path)
    return files, problems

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
        if not os.path.isfile(filepath):
            return None
        count = Counter()
        total = 0
        with open(filepath, "rb") as f:
            while True:
                buf = f.read(65536)
                if not buf:
                    break
                count.update(buf)
                total += len(buf)
        if total == 0:
            return 0.0
        ent = 0.0
        for c in count.values():
            if c > 0:
                p    = c / total
                ent -= p * math.log2(p)
        return round(ent, 4)
    except Exception:
        return None

def read_hex_dump(filepath: str, max_bytes: int = 4096) -> str:
    try:
        max_bytes = max(16, min(max_bytes, 1 << 20))
        if not os.path.isfile(filepath):
            return "Error reading file: not a regular file"
        with open(filepath, "rb") as f:
            data = f.read(max_bytes)
        lines = []
        for i in range(0, len(data), 16):
            chunk  = data[i:i+16]
            hex_p  = " ".join(f"{b:02x}" for b in chunk)
            asc_p  = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            lines.append(f"{i:08x}  {hex_p:<47}  |{asc_p}|")
        if os.path.getsize(filepath) > max_bytes:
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
        "error":       ha is None or hb is None,
        "sha256_a":    ha or "ERROR",
        "sha256_b":    hb or "ERROR",
        "size_a":      ma.get("size", 0),
        "size_b":      mb.get("size", 0),
        "size_match":  ma.get("size") == mb.get("size"),
        "name_a":      ma.get("name", "?"),
        "name_b":      mb.get("name", "?"),
    }
