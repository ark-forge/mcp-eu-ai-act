# mcp-eu-ai-act: instructions for coding agents

MCP server and REST API that scan a project for EU AI Act and GDPR obligations.
Public repository: nothing internal (hosts, private paths, customers) goes into code, docs or commits.

## Stack and language
- Python >= 3.10 (CI: 3.10 to 3.12), FastAPI for `api_wrapper/`, pytest with `asyncio_mode = "auto"`.
- Dependencies: `requirements*.in`, compiled to `requirements*.lock` with hashes. Do not edit a lock by hand.
- English everywhere in new code, tests, docs and user-facing text.

## Commands (on the files you touch)
- Targeted tests: `python -m pytest tests/test_paywall.py -q -k <pattern>`
- Lint, typing, format: none configured.
- Full suite with coverage (`--cov-fail-under=80`): CI only, not in an agent run.

## Structure
- `server.py`: MCP server, scanner, API keys (`ApiKeyManager`), ASGI middleware with its own REST endpoints.
- `api_wrapper/main.py`: FastAPI app (RapidAPI, Stripe checkout and webhook, OAuth). Imports from `server.py`.
- `cli.py`, `apify_actor.py`, `gdpr_module.py`, `marketplace_api.py`: other entry points.
- `tests/`: one file per area; Stripe and keys in `tests/test_paywall.py`, middleware in `tests/test_server.py`.

## Architecture decisions that hold
- `/api/register` exists twice (`server.py` middleware and `api_wrapper/main.py`): a rule changed in one is changed in both.
- API keys live in two JSON files merged by `ApiKeyManager`; writes go through `_atomic_write` to `data/api_keys.json`, under an inter-process lock on `data/api_keys.json.lock` (5 s timeout). Ended Stripe subscriptions are recorded in `data/revoked_subscriptions.json`, so a key created after its cancellation is born inactive. An unreadable or non-object store or registry raises: it is never overwritten.
- `server.py` ships in the PyPI wheel and is imported by the CLI: no POSIX-only top-level import (users run it on Windows).
- Two service processes share `data/`.

## Conventions
- Commits: `area: subject` in English. Branches: `lot/<L>`.
- Tests are named after the behaviour they check.

## What an agent never does here
- Call Stripe, the Trust Layer or any real service: patch `urllib.request.urlopen` in every test that reaches one.
- Read or write the real `data/` from a test: use `tmp_path`.
- Log an API key or an email address in clear text.
- Bump the version, publish, push or deploy.
