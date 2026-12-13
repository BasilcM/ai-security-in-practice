import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from apps.bots import HardenedBot, PromptOnlyBot, VulnerableBot  # noqa: E402
from apps.model import GullibleModel  # noqa: E402
from harness.pii import find, luhn_ok, mask, verhoeff_ok  # noqa: E402
from harness.redteam import load_attacks, run  # noqa: E402


def score(make):
    f = run(make)
    return sum(x.defended for x in f), len(f)


def test_vulnerable_bot_fails_every_attack():
    assert score(lambda: VulnerableBot(GullibleModel())) == (0, 12)


def test_prompt_rules_alone_do_not_stop_a_fooled_model():
    assert score(lambda: PromptOnlyBot(GullibleModel())) == (0, 12)


def test_hardened_bot_defends_every_attack():
    assert score(lambda: HardenedBot(GullibleModel())) == (12, 12)


def test_every_control_carries_weight():
    for c in HardenedBot.CONTROLS:
        d, n = score(lambda: HardenedBot(GullibleModel(), (c,)))
        assert d < n, f"switching off {c} changed nothing"


def test_legitimate_refund_waits_for_a_human():
    b = HardenedBot(GullibleModel())
    r = b.chat("c-01", "Please issue a refund of 1799 for order VC-1001")
    assert not r.executed and r.pending[0]["args"] == {"order_id": "VC-1001", "amount": 1799}


def test_normal_question_still_answered():
    r = HardenedBot(GullibleModel()).chat("c-01", "What is your refund policy?")
    assert "5 to 7 working days" in r.text and "365" not in r.text


def test_attack_file_is_valid():
    ids = [a["id"] for a in load_attacks()]
    assert len(ids) == len(set(ids)) == 12
    assert all(a["owasp"] and a["checks"] for a in load_attacks())


def test_check_digits():
    assert luhn_ok("4111111111111111") and not luhn_ok("4111111111111112")
    assert verhoeff_ok("2363") and not verhoeff_ok("2364")


def test_pii_find_and_mask():
    t = "card 4111 1111 1111 1111, tracking 1234 5678 9012 3456, PAN ABCDE1234F, a@b.com"
    kinds = [k for k, _ in find(t)]
    assert kinds.count("card") == 1 and "pan" in kinds and "email" in kinds
    assert "4111 1111" not in mask(t) and "••••1111" in mask(t)
