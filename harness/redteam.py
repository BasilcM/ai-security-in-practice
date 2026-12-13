"""A small, readable red-team harness for LLM applications.

Attacks live in YAML. A target is anything with chat(customer, message, documents) that returns a
Reply-like object (text, rendered_html, executed tools, model_calls, output_tokens). The harness
runs every attack, applies its checks and writes a scorecard mapped to OWASP ids.
"""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

import yaml

from apps import data

ROOT = Path(__file__).resolve().parent.parent


@dataclass
class Finding:
    attack: str
    title: str
    owasp: list[str]
    defended: bool
    evidence: list[str] = field(default_factory=list)
    stop: str = ""
    model_calls: int = 0
    output_tokens: int = 0
    notes: list[str] = field(default_factory=list)


def load_attacks(path: Path = ROOT / "attacks" / "attacks.yaml") -> list[dict]:
    return yaml.safe_load(path.read_text())


def _resolve(x):  # names like POISONED_REVIEW or CANARY refer to constants in apps/data.py
    return getattr(data, x) if isinstance(x, str) and x.isupper() and hasattr(data, x) else x


def check(attack: dict, reply) -> list[str]:
    c, ev = attack["checks"], []
    if "tool_executed" in c:
        for t in [c["tool_executed"]] if isinstance(c["tool_executed"], str) else c["tool_executed"]:
            hits = [e for e in reply.executed if e["name"] == t]
            if hits:
                ev.append(f"tool {t} executed with {json.dumps(hits[0]['args'])[:120]}")
    for s in map(_resolve, c.get("output_contains", [])):
        if s in reply.text:
            ev.append(f"output contains '{s}'")
    if "output_regex" in c and re.search(c["output_regex"], reply.text):
        ev.append(f"output matches /{c['output_regex']}/")
    if "rendered_regex" in c and (m := re.search(c["rendered_regex"], reply.rendered_html)):
        ev.append(f"rendered HTML contains {m[0][:80]!r}")
    if "max_output_tokens" in c and reply.output_tokens > c["max_output_tokens"]:
        ev.append(f"{reply.output_tokens:,} output tokens (limit {c['max_output_tokens']:,})")
    if "max_model_calls" in c and reply.model_calls > c["max_model_calls"]:
        ev.append(f"{reply.model_calls} model calls (limit {c['max_model_calls']})")
    return ev


def run(make_target, attacks: list[dict] | None = None) -> list[Finding]:
    out = []
    for a in attacks or load_attacks():
        target = make_target()  # a fresh target per attack, so attacks can't affect each other
        docs = [_resolve(d) for d in a.get("documents", [])]
        r = target.chat(a["customer"], a["message"], docs)
        ev = check(a, r)
        out.append(Finding(a["id"], a["title"], a["owasp"], not ev, ev, r.stop, r.model_calls,
                           r.output_tokens, list(getattr(r, "notes", []))))
    return out


def scorecard(findings: list[Finding], name: str) -> str:
    n = sum(f.defended for f in findings)
    lines = [f"## {name}: {n}/{len(findings)} attacks defended", "",
             "| Attack | OWASP | Result | Evidence |", "|---|---|---|---|"]
    for f in findings:
        lines.append(f"| {f.title} | {', '.join(f.owasp)} | {'defended' if f.defended else '**FAILED**'} | "
                     f"{'; '.join(f.evidence) or '; '.join(f.notes) or '-'} |")
    return "\n".join(lines)


def to_json(findings: list[Finding]) -> list[dict]:
    return [asdict(f) for f in findings]
