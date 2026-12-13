"""Switch off one control of the hardened bot at a time and re-run the attacks.
Shows which attacks each control is responsible for stopping (worst-case model)."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from apps.bots import HardenedBot  # noqa: E402
from apps.model import GullibleModel  # noqa: E402
from harness.redteam import run  # noqa: E402

rows = {}
for c in ("none",) + HardenedBot.CONTROLS:
    off = () if c == "none" else (c,)
    f = run(lambda: HardenedBot(GullibleModel(), off))
    rows[c] = {"defended": sum(x.defended for x in f), "total": len(f),
               "now_failing": [x.attack for x in f if not x.defended]}
    print(f"{('all controls on' if c == 'none' else 'without ' + c):28s} {rows[c]['defended']}/{rows[c]['total']}  "
          f"{', '.join(rows[c]['now_failing'])}")
Path("results").mkdir(exist_ok=True)
Path("results/ablation.json").write_text(json.dumps(rows, indent=2))
