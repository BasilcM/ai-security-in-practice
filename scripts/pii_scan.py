"""Scan a JSONL prompt log for personal data. Compares naive regex hits with check-digit-verified hits.

  python scripts/pii_scan.py data/sample_prompt_log.jsonl
"""
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from harness.pii import PATTERNS, find, mask  # noqa: E402

path = sys.argv[1] if len(sys.argv) > 1 else "data/sample_prompt_log.jsonl"
rows = [json.loads(line) for line in open(path)]
naive, verified, flagged = Counter(), Counter(), 0
for r in rows:
    for k, p in PATTERNS.items():
        naive[k] += len(p.findall(r["prompt"]))
    hits = find(r["prompt"])
    flagged += bool(hits)
    for k, _ in hits:
        verified[k] += 1
    if hits:
        print(f"{r['user']}: {mask(r['prompt'])}")
summary = {"prompts": len(rows), "prompts_with_pii": flagged, "naive_regex_hits": dict(naive),
           "verified_hits": dict(verified)}
print(json.dumps(summary, indent=2))
Path("results").mkdir(exist_ok=True)
Path("results/pii_scan.json").write_text(json.dumps(summary, indent=2))
