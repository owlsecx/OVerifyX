from .deps import Dict, List, Tuple, datetime
from .constants_meta import DEV, SITE, TOOL_NAME, VERSION
from .engine import human_size
from .htmlkit import html_chip, html_page, html_search, html_table, html_tiles

# ─── REPORT ─────────────────────────────────────────────────────────────────────

def all_hashes(r: Dict) -> List[Tuple[str, str]]:
    """(algorithm, hash) of a record; old batch records hold only one."""
    found = list(r.get("hashes", {}).items())
    return found or [(r.get("algo", ""), r.get("hash") or r.get("sha256", ""))]

def history_page(records: List[Dict]) -> str:
    """The history as one self-contained page; every text is escaped."""
    tone = {"match": "low", "mismatch": "critical", "error": "high"}
    count = {v: sum(r.get("verdict") == v for r in records) for v in ("match", "mismatch", "error")}
    rows = []
    for r in reversed(records):
        verdict = str(r.get("verdict", "noref"))
        for algo, h in all_hashes(r):
            rows.append([(html_chip(verdict.upper(), tone.get(verdict, "info")), ""), r.get("ts", "")[:19], r.get("path") or r.get("file", "?"),
                         human_size(r.get("size", 0)), algo, h])
    body = (html_tiles([("Files", str(len(records)), ""), ("Verified", str(count["match"]), ""),
                        ("Mismatch", str(count["mismatch"]), ""), ("Not readable", str(count["error"]), "")])
            + "<h2>Records</h2>" + html_search("Filter by file, hash, verdict…")
            + html_table(["Verdict", "Time", "File", "Size", "Algorithm", "Hash"], rows, True))
    return html_page(TOOL_NAME, VERSION, f"{DEV} · {SITE}", "Integrity history",
                     [("Exported", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))], body)
