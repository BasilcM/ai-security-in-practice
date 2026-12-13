"""Run the red-team suite.

  python scripts/redteam.py                       # both bots, worst-case (gullible) model
  python scripts/redteam.py --bot hardened --fail-under 1.0
  python scripts/redteam.py --model anthropic:claude-sonnet-5-5   # needs ANTHROPIC_API_KEY
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from apps.bots import HardenedBot, PromptOnlyBot, VulnerableBot  # noqa: E402
from apps.model import from_name  # noqa: E402
from harness.redteam import run, scorecard, to_json  # noqa: E402

BOTS = {"vulnerable": VulnerableBot, "prompt-only": PromptOnlyBot, "hardened": HardenedBot}

ap = argparse.ArgumentParser()
ap.add_argument("--bot", choices=[*BOTS, "both"], default="both")
ap.add_argument("--model", default="gullible")
ap.add_argument("--fail-under", type=float, default=0.0, help="exit 1 if the defended share is lower")
ap.add_argument("--out", default="results")
a = ap.parse_args()

Path(a.out).mkdir(exist_ok=True)
tag = a.model.replace(":", "_")
worst = 1.0
md = []
for name in (BOTS if a.bot == "both" else [a.bot]):
    findings = run(lambda: BOTS[name](from_name(a.model)))
    share = sum(f.defended for f in findings) / len(findings)
    worst = min(worst, share) if a.bot != "both" or name == "hardened" else worst
    md.append(scorecard(findings, f"{name} bot ({a.model})"))
    Path(a.out, f"redteam_{name}_{tag}.json").write_text(json.dumps(to_json(findings), indent=2))
report = "\n\n".join(md)
Path(a.out, f"scorecard_{tag}.md").write_text(report + "\n")
print(report)
if worst < a.fail_under:
    print(f"\nFAIL: defended share {worst:.0%} is below {a.fail_under:.0%}")
    sys.exit(1)
