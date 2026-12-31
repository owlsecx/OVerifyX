from .deps import Dict, List, Path, json, os

# ─── PERSISTENT HISTORY ─────────────────────────────────────────────────────────
HISTORY_FILE = Path.home() / ".overifyx" / "history.json"

def load_persistent_history() -> List[Dict]:
    try:
        with open(HISTORY_FILE, encoding="utf-8") as f:
            data = json.load(f)
        return [r for r in data if isinstance(r, dict)] if isinstance(data, list) else []
    except (OSError, ValueError):
        return []

def save_persistent_history(records: List[Dict]) -> str:
    """Write the last 500 records; returns the reason when that fails."""
    # Persistent history is opt-in. Explicit clearing remains available.
    if records and os.environ.get("OVERIFYX_SAVE_HISTORY") != "1":
        return ""
    try:
        HISTORY_FILE.parent.mkdir(parents=True, exist_ok=True)
        part = HISTORY_FILE.with_suffix(".part")
        with open(part, "w", encoding="utf-8") as f:
            json.dump(records[-500:], f, indent=2)
        os.replace(part, HISTORY_FILE)
        return ""
    except OSError as e:
        return e.strerror or str(e)
