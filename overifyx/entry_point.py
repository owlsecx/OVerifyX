from .deps import Path, argparse, hashlib, shutil, sys, tk, zlib
from .constants_meta import ALGORITHMS, DEV, HASH_ALGO_MAP, SITE, TOOL_NAME, VERSION
from .engine import compute_hash
# ─── ENTRY POINT ──────────────────────────────────────────────────────────────────
def main():
    ap = argparse.ArgumentParser(prog=TOOL_NAME, description="File integrity suite (desktop window).", epilog=f"{DEV} · {SITE}")
    ap.add_argument("--self-test", action="store_true", help="check every algorithm on a sample file, without a window")
    ap.add_argument("--version", action="version", version=f"{TOOL_NAME} {VERSION}")
    if ap.parse_args().self_test:
        raise SystemExit(run_self_test())
    try:
        import tkinter
        from .gui import OVerifyXGUI
    except ImportError as e:
        raise SystemExit(f'OVerifyX: cannot open the window, tkinter/X11 libraries are required ({e})')
    try:
        app = OVerifyXGUI()
    except tkinter.TclError as e:
        print(f"{TOOL_NAME}: the window cannot be opened: {e}\nThis tool needs a desktop session.", file=sys.stderr)
        raise SystemExit(1)
    try:
        app.mainloop()
    except KeyboardInterrupt:
        app.destroy()

def run_self_test() -> int:
    import tempfile
    print(f"{TOOL_NAME} Self-Test (offline)")
    data = b"owl-verifyx-self-test" * 9000          # more than one read
    folder = Path(tempfile.mkdtemp(prefix="ovx_st_"))
    failed = 0
    try:
        sample = folder / "a.bin"
        sample.write_bytes(data)
        for name in ALGORITHMS:
            want = format(zlib.crc32(data), "08x") if name == "CRC32" else hashlib.new(HASH_ALGO_MAP[name], data).hexdigest()
            good = compute_hash(str(sample), name) == want
            failed += not good
            print(("  [ OK ] " if good else "  [FAIL] ") + name)
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    print(("ALL PASS" if not failed else "FAILED") + f": {len(ALGORITHMS) - failed} ok, {failed} fail")
    return 1 if failed else 0
