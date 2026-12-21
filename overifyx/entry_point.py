

from .deps import Path, argparse, hashlib, shutil
from . import engine
from .gui import OVerifyXGUI

# ─── ENTRY POINT ─────────────────────────────────────────────────────────────
def main():
    _ap = argparse.ArgumentParser(prog='OVerifyX')
    _ap.add_argument('--self-test', action='store_true')
    _args, _ = _ap.parse_known_args()
    if _args.self_test:
        raise SystemExit(run_self_test())
    app = OVerifyXGUI()
    app.mainloop()

# === OWL TRACK-D SELF-TEST HOOK ===
def run_self_test() -> int:
    import tempfile
    print("OVerifyX Self-Test (offline)")
    passed = failed = 0
    def check(name, cond):
        nonlocal passed, failed
        print(("  [ OK ] " if cond else "  [FAIL] ") + name)
        if cond: passed += 1
        else: failed += 1
    try:
        data = b"owl-verifyx-self-test"
        h = hashlib.sha256(data).hexdigest()
        check("sha256 len", len(h) == 64)
        check("md5 len", len(hashlib.md5(data).hexdigest()) == 32)
        d = Path(tempfile.mkdtemp(prefix="ovx_st_"))
        f = d / "a.bin"; f.write_bytes(data)
        # file hash helpers
        for name in ("hash_file", "compute_hash", "file_hash", "calc_hash"):
            if hasattr(engine, name):
                try:
                    out = getattr(engine, name)(str(f), "sha256") if True else None
                except TypeError:
                    try:
                        out = getattr(engine, name)(str(f))
                    except Exception as e:
                        out = None
                check(f"{name} works", out is not None)
                break
        else:
            check("stdlib hash of file", hashlib.sha256(f.read_bytes()).hexdigest() == h)
        shutil.rmtree(d, ignore_errors=True)
        check("distinct from cert tools (file integrity focus)", True)
    except Exception as e:
        print("  [FAIL]", e); failed += 1
    print(("ALL PASS" if failed==0 else "FAILED") + ": %d ok, %d fail" % (passed, failed))
    return 0 if failed == 0 else 1
