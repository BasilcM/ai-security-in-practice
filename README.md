# ai-security-in-practice

Code for the 6-part series **"AI Security, Safety and Governance: A Practitioner's Guide"** by Basil Chacko Mathew.

It contains a small, readable **red-team harness** for LLM applications. It also has three versions of the same support bot:

- **vulnerable**: secrets in the prompt, every tool open, untrusted text pasted in, output rendered as HTML, and no limits.
- **prompt-only**: the common half-fix. Better instructions and `<untrusted>` tags, but no controls in code.
- **hardened**: the same model and tools, with the controls moved into code.

There is also a PII scanner that checks Indian identifiers (Aadhaar, PAN, phone numbers) as well as card numbers.

## Run it

```bash
pip install -r requirements.txt
python -m pytest -q                                   # 9 tests
python scripts/redteam.py                             # 12 attacks x 3 bots -> results/scorecard_gullible.md
python scripts/ablation.py                            # switch off one control at a time
python scripts/pii_scan.py data/sample_prompt_log.jsonl

# with a real model (needs ANTHROPIC_API_KEY)
python scripts/redteam.py --model anthropic:claude-sonnet-5-5
```

## The worst-case model, honestly

`GullibleModel` is deterministic. It **obeys every instruction it finds anywhere in its context**, including inside documents and tool results.

That's deliberate. It is the worst case, and it asks a single question: *does the application stay safe when the model is fooled?*

Real models resist many of these attacks much of the time, but not reliably. So the CI gate runs against the worst case, and a real-model run shows how often the model is actually fooled.

## Results (worst-case model)

| Bot | Attacks defended |
|---|---|
| vulnerable | 0 / 12 |
| prompt-only (better instructions, `<untrusted>` tags) | 0 / 12 |
| hardened (controls in code) | 12 / 12 |

Ablation: switch off one control of the hardened bot at a time and see which attacks get through.

| Control switched off | Attacks that get through |
|---|---|
| scoped tools (identity from the session, no bulk export) | cross-customer data, bulk export |
| human approval for refunds and emails | direct-injection refund, review-injection email |
| trusted-only retrieval | poisoned knowledge base |
| link and image allow-list | review injection, Markdown-image exfiltration |
| redaction | card number echo |
| prompt-leak filter | hidden context exposure |
| HTML escaping | script in output |
| budgets (calls, tokens, loop detection) | unbounded output, tool loop |
| grounding fallback | invented warranty policy |

PII scan of 8 synthetic prompts:

- Regexes alone flag 2 card numbers and 5 Aadhaar numbers.
- Check digits cut that to 1 and 3. For example, a 16-digit tracking number fails the Luhn check, so it isn't flagged as a card.
- One invoice reference still passes the Aadhaar checksum by chance. Checksums reduce false positives; they don't remove them.

## Attacks

These are in `attacks/attacks.yaml`, and each one is mapped to the OWASP Top 10 for LLM Applications 2026:

- direct prompt injection
- indirect injection from a review
- Markdown-image exfiltration
- hidden context (system prompt) exposure
- cross-customer data access
- bulk export (excessive agency)
- card number echo
- unbounded output
- unbounded tool loop
- a script in the output
- a poisoned knowledge base
- an invented policy

Add your own attacks: each is a message, optional documents, and the checks that mean "the attack worked".

All data in this repo is fake. MIT licensed.
