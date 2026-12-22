

from .deps import Dict, List, Path, json

# ─── PERSISTENT HISTORY ──────────────────────────────────────────────────────
HISTORY_FILE = Path.home() / ".overifyx" / "history.json"
HISTORY_FILE.parent.mkdir(parents=True, exist_ok=True)

def load_persistent_history() -> List[Dict]:
    if HISTORY_FILE.exists():
        try:
            with open(HISTORY_FILE) as f:
                return json.load(f)
        except Exception:
            pass
    return []

def save_persistent_history(records: List[Dict]):
    # Persistent history is opt-in. Explicit clearing remains available.
    import os
    if records and os.environ.get("OVERIFYX_SAVE_HISTORY") != "1":
        return
    try:
        with open(HISTORY_FILE, "w") as f:
            json.dump(records[-500:], f, indent=2)
    except Exception:
        pass
