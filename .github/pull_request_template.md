## What changed for the analyst

## How I tested it

## Checklist

- [ ] Tests run offline; I ran the tests for the code I changed and `ruff check`
- [ ] The four protected tests are unchanged (`test_authz`, `test_decisions`, `test_send_request`, `test_autonomy`)
- [ ] Every new op has an exposure tag (`human_only` for analyst actions) and an offline test
- [ ] Target traffic only goes through registered ops; no secrets in results, events, logs or evidence
- [ ] No new dependencies (or the issue where we agreed on one: #)
- [ ] Docs updated with the code (README, AGENTS.md, skills and their `.claude` mirrors, STATUS, CHANGELOG)
- [ ] Ran `python scripts/gen_docs.py` if I added or changed an op
- [ ] I say below what I did not verify
