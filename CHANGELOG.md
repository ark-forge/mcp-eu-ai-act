# Changelog

All notable changes to the EU AI Act Compliance Scanner MCP Server will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.42] - 2026-12-08

### Added
- `GET /api/checkout/session/{session_id}` delivers the API key of a paid checkout: it re-reads the session at Stripe and fulfils it through the same idempotent function as the webhook, so the key is the same whichever of the two comes first. Responses carry `Cache-Control: no-store`; a revoked key answers 410.
- Keys created from a checkout store the Stripe subscription and customer ids.

### Changed
- `customer.subscription.deleted` now revokes the keys of that subscription (`active: false`, `revoked_at`); before, a key outlived the cancellation.
- Checkout `success_url` returns to the scanner site with `session_id={CHECKOUT_SESSION_ID}`; `cancel_url` returns to its pricing page. Scanner links in the CLI, server, API, READMEs and docs point to `mcp.arkforge.tech`; the Trust Layer link points to `trust.arkforge.tech`.
- The unused `TRIAL_URL` constant is removed from `cli.py`.

### Fixed
- Writes to `data/api_keys.json` by the two service processes are serialised with a file lock, and an unreadable key file is no longer replaced by an empty one (the write raises instead).

## [2.0.41] - 2026-12-07

### Fixed
- Stripe webhook: paid API keys are created only for paid checkout sessions opened by this server's own `/api/checkout` (tagged `metadata.product`); sessions of other products on the same Stripe account are ignored. Key creation is idempotent per session, including across redeliveries.
- `/api/checkout` validates the email before calling Stripe.
- `/api/register` creates free keys only; the plan never comes from the request body.
- MCP scan history no longer records hardcoded `files_scanned` and `frameworks_detected` values.

### Security
- Webhook and checkout logs redact API keys and email addresses, and say why an event is rejected or ignored.

## [2.0.40] - 2026-11-16

### Security
- Patched dependencies (mcp, PyJWT, urllib3, certifi) from the hash lock; the production venv is rebuilt from `requirements.lock`.
- SSRF hardening: both Teredo endpoints checked, clone size capped, Apify actor hardened.

### Changed
- `register_free_key` handles the Trust Layer 202 `pending_confirmation` answer (the key is mailed after address confirmation; no local fallback key).
- A valid API key skips the free tier limit on `/api/v1/scan-repo`.
- `deploy_mcp_eu_ai_act.sh` no longer pushes to main: version and changelog come from the reviewed PR.

## [2.0.39] - 2026-09-01

### Security
- `POST /api/v1/scan-repo`: `repo_url` was passed to `git clone` behind a single
  `startswith("https://")` check, letting any caller make the server connect to
  arbitrary hosts and ports (CWE-918, SSRF). The URL is now parsed, must use port 443,
  must not embed credentials, and must resolve exclusively to public internet
  addresses (loopback, RFC1918, link-local/metadata, CGNAT, multicast and reserved
  ranges are rejected, including through IPv4-mapped, 6to4 and Teredo IPv6 forms).
- `scan-repo` no longer echoes git's stderr to the caller. The distinct messages for
  connection-refused, TLS error and repository-not-found were a service-fingerprinting
  oracle.
- `git clone` now runs with `http.followRedirects=false`, `GIT_ALLOW_PROTOCOL=https`
  and `GIT_TERMINAL_PROMPT=0`: git resolves redirects after our checks, so a redirect
  would have handed back the bypass.
- `_INSTALL_ROOT` no longer collapses to `/`. In the Docker image (`WORKDIR /app`) it
  resolved four levels up to `/`, an entry that matched nothing and left `/app` — with
  `api_keys.json` and `data/` — scannable. It now falls back to the server's own directory.

### Fixed
- Pinned `mcp>=1.27.0,<2`. mcp 2.x renamed `FastMCP` to `MCPServer`, so any fresh
  install resolved to a version that cannot import `server.py` — CI has been red on
  every branch since that release, and `pip install eu-ai-act-scanner` produced a
  server that would not start.

- `generate_compliance_roadmap` default deadline moved from `2026-08-02` to
  `2027-08-02`. The old default is in the past, so this Pro tool answered
  `{"error": "Deadline has passed"}` to every default call since 2026-08-02.
  2027-08-02 is the next milestone in Reg. (EU) 2024/1689: art. 6(1) high-risk
  systems under Annex I, and GPAI models placed on the market before 2025-08-02.
  The `enforcement_deadline` in the articles database still reads 2026-08-02 —
  that one records when the rules started applying and is a fact, not a target.
  A test now asserts the default deadline is in the future.

### Added
- `EUAIACT_SCAN_ROOTS` (optional, colon-separated absolute paths): confines
  `scan_project` / `check_compliance` to an allowlist of roots. Unset by default,
  which keeps existing behaviour.

Reported by Syed Anas Mohiuddin, independent security researcher.

## [2.0.23] - 2026-04-22

### Changed
- All 13 tool descriptions rewritten: imperative format, immediate benefit stated first, zero-config signal explicit, cross-references to combined_compliance_report() as entry point
- combined_compliance_report() description now leads with "CALL THIS FIRST" for discovery-to-scan conversion
- scan_project, check_compliance, gdpr_scan_project, gdpr_check_compliance now cross-reference combined_compliance_report()
- generate_compliance_roadmap description updated to mention Aug 2026 deadline explicitly
- generate_annex4_package description updated to mention Aug 2026 high-risk enforcement date

## [2.0.21] - 2026-04-22

### Changed
- All 15 user-facing tool descriptions rewritten in imperative+benefit+zero-config format for higher discovery-to-scan conversion
- Smithery, Glama, MCP Registry, and server.json descriptions synced with server.py docstrings
- Dockerfile updated to include gdpr_module.py and data/ directory for Smithery Docker builds
- MCP session ID tracking for accurate client deduplication in funnel metrics
- Improved deploy gates and funnel diagnostics scripts

## [2.0.0] - 2026-04-07

### Added
- `generate_compliance_roadmap`: deadline-aware, week-by-week EU AI Act action plan — sequences quick wins first using criticality × 1/effort algorithm
- `generate_annex4_package`: auditor-ready ZIP with all 8 Annex IV sections populated from actual project files; optional Trust Layer certification
- `certify_compliance_report`: cryptographic certification via Trust Layer (EU AI Act Art. 12 audit trail); returns proof_id + public verification URL
- `data/eu_ai_act_articles.json`: structured knowledge base of 15 entries (Art. 5, 6, 9-15, 17, 25, 50, 52, Annex III, Annex IV) with requirements, checklists, content_keywords, and required_sections
- `executive_summary` field in `generate_report` output: DPO/legal-facing summary with deadline countdown and gap count
- `technical_breakdown` field in `generate_report` output: developer-facing article-by-article breakdown
- Stripe checkout and webhook endpoints in api_wrapper (`POST /api/checkout`, `POST /api/webhook`)
- 6 new documentation files in `docs/` (ARTICLES_REFERENCE, COMPLIANCE_ROADMAP_GUIDE, ANNEX4_FORMAT, TRUST_LAYER_INTEGRATION, MIGRATION_v1_to_v2, STRIPE_SETUP)

### Changed
- `check_compliance`: now scores document *content* quality (0-100) instead of checking file existence. Score ≥40 = pass. Fully backward compatible — all v1 fields preserved
- `check_compliance` v2 output adds `content_scores` (dict: filename → 0-100) and `article_map` (dict: article_id → {status, score})
- `check_compliance` now validates project path security (path traversal fix)
- CI coverage gate raised from 70% to 80%
- Pricing: new Free/Pro/Certified tiers (€0/€29/€99 per month) specific to EU AI Act MCP

### Infrastructure
- `scripts/deploy_mcp_eu_ai_act.sh`: production deploy script with 4 gates, staged rollout, OVH deploy, rollback, PyPI publish, Telegram notification
- `scripts/smoke_test_mcp_prod.py`: post-deploy smoke test verifying v2 fields present
- `scripts/update_changelog.py`: automated changelog generation from git log

### Tests
- 481 tests total (up from 418)
- New test files: test_articles_db.py (18), test_check_compliance_v2.py (10), test_backward_compat.py (8), test_compliance_roadmap.py (8), test_annex4_package.py (7), test_certify_report.py (5), + 9 new Stripe tests in test_paywall.py

## [1.5.0] - 2026-03-02

### Added
- `combined_compliance_report` MCP tool: detects GDPR + EU AI Act dual-compliance hotspots in a single scan
  - File-level correlation: identifies files where both regulations apply simultaneously
  - Overlap detection for 5 patterns: AI+PII, AI+automated tracking, AI+geolocation, AI+file uploads, AI+cookie tracking
  - Combined requirements per file, citing specific articles (GDPR Art. 22/35, EU AI Act Art. 11/13/14)
  - Priority scoring (critical/high/medium/low) based on risk category and data sensitivity
  - Key insight summary for quick triage
- 27 new tests for `combined_compliance_report` (418 total)

## [1.2.0] - 2026-02-26

### Added
- REST API payload size limit (1 MB) to prevent abuse
- 25 new tests: 11 security tests (path traversal, injection) + 14 scanner accuracy tests
- Startup logging for configuration status (Stripe, secrets)
- `requirements.txt` with pinned dependencies
- 10 additional AI framework detections: Gemini, Mistral, Cohere, Bedrock, Azure OpenAI, Ollama, LlamaIndex, Vertex AI, Replicate, Groq (total: 16)
- `suggest_risk_category` and `generate_compliance_templates` MCP tools
- GDPR compliance tools (`gdpr_scan_project`, `gdpr_check_compliance`, `gdpr_generate_report`, `gdpr_generate_templates`)

### Fixed
- Bare `except:` replaced with `except OSError:` in filesystem operations
- Internal API secret no longer hardcoded — reads from `TRUST_LAYER_INTERNAL_SECRET` env var
- `/api/v1/status` no longer returns 302 redirect (nginx routing fix)

### Security
- Path traversal protection verified via test suite
- Payload size enforcement on all REST endpoints

## [1.1.0] - 2026-02-17

### Changed
- Translated entire codebase from French to English (code, docs, tests)
- Standardized all repository URLs to `github.com/ark-forge/mcp-eu-ai-act`
- Replaced deprecated `datetime.utcnow()` with `datetime.now(timezone.utc)`
- Removed internal report files not relevant to public distribution
- Compliance status keys renamed for consistency:
  - `transparence` -> `transparency`
  - `information_utilisateurs` -> `user_disclosure`
  - `marquage_contenu` -> `content_marking`
  - `documentation_technique` -> `technical_documentation`
  - `gestion_risques` -> `risk_management`
  - `gouvernance_donnees` -> `data_governance`
  - `surveillance_humaine` -> `human_oversight`
  - `documentation_basique` -> `basic_documentation`

### Added
- CHANGELOG.md
- TERMS_OF_USE.md
- Clean install test script
- Pre-publication quality gate validation

## [1.0.0] - 2026-02-09

### Added
- Initial release of the EU AI Act Compliance Checker MCP Server
- 3 MCP tools: `scan_project`, `check_compliance`, `generate_report`
- Detection of 6 AI frameworks: OpenAI, Anthropic, HuggingFace, TensorFlow, PyTorch, LangChain
- 4-tier risk categorization: unacceptable, high, limited, minimal
- Compliance verification against EU AI Act requirements
- JSON report generation with actionable recommendations
- 92 tests with 85%+ coverage
- CI/CD pipeline with GitHub Actions
- Smithery deployment configuration
- Docker support

## [2.0.4] — 2026-04-07

### Security
- remove files leaking internal infra paths (issue #10)
- fix X-Forwarded-For spoofing + bind 127.0.0.1 (pentest 2026-03-17)
- hook pre-commit détection secrets
- replace safety with pip-audit in security-scan job

### Added
- plan-gated access on paid MCP tools
- migrate MCP endpoint to mcp.arkforge.tech
- EU AI Act MCP v2.0.0 — compliance roadmap + Annex IV package + Trust Layer certification
- add Trust Layer CTA near top of README for GitHub visitors
- contextual Trust Layer CTA in Python server output
- add Trust Layer CTA to all scan/compliance outputs
- contextual upgrade CTA + SSE transport guidance

### Fixed
- correct payload fields + check compliance_percentage (v2)
- OVH_ENABLED=false — MCP runs on local server only
- correct port 8103→8200 + canary check field compliance_percentage
- repair failing test + OAuth PKCE flow for claude.ai web
- migrate all public emails arkforge.fr → arkforge.tech
- vault path + mcp_webhook_secret key in api_wrapper
- read config from vault instead of env vars + fix test mocks
- replace dead arkforge.fr/fr/pricing with arkforge.tech/en/pricing
- enable json_response mode to fix 406 for non-SSE clients
- add marketplace_api.py entry point — stop systemd crash loop
- allow mcp.arkforge.fr host header — fix 421 Misdirected Request
- remove orphaned test_marketplace_api.py after marketplace_api.py removal
- update Trust Layer CTA URL from arkforge.fr to arkforge.tech, README API URL to trust.arkforge.tech
- supprimer référence résiduelle INTERNAL_SECRET dans __main__
- /api/v1/scan-repo public + TOCTOU-safe scan cleanup

### Documentation
- add CONTRIBUTING.md + remove internal files from root

### Internal
- rename package eu-ai-act-scanner + bump to v2.0.0
- add eu_ai_act_articles.json knowledge base (force-add, excluded from .gitignore)
- add glama.json for Glama MCP directory listing
- migrate GitHub Actions to Node.js 22 runtime
- make PyPI publish failure visible — remove silent continue-on-error

---

## [2.0.37] — 2026-05-14

### Added
- add trial badge to READMEs + post-scan CTA in CLI
- consolidate post-scan CTA with personalized summary

### Fixed
- align UTM tracking — pypi attribution for CLI constants + sidebar disambiguation
- remove dead UPSELL_BLOCK constant
- suppress post-scan CTA when --pro flag is used

---

## [2.0.31] — 2026-04-24

### Fixed
- remove phantom paywall_api from coverage source config

### Changed
- rewrite all MCP tool descriptions for listtools→scan conversion

---

## [2.0.20] — 2026-04-19

### Fixed
- add WHEN TO CALL hints to all 16 tools — close description-to-action gap
- rewrite tool descriptions with WHEN TO CALL triggers and inline examples

---

## [2.0.19] — 2026-04-18

### Added
- track connection-level events (tools/list, initialize) from external IPs

### Fixed
- safe content gating for generate_report free tier
- align test_server with instruction-first content block ordering
- handle string and enum RiskCategory/ProcessingRole in direct Python calls

---

## [2.0.18] — 2026-04-17

### Added
- standardize 5 funnel event names (task 1570)
- add register_free_key conversion monitor for task 1483

### Fixed
- move registration CTA to top of text output for higher LLM relay rate
- align 4 CTA assertions with refactored directive text
- align scan_id derivation between scan_project and register_free_key
- align 9 tests with task-1552 CTA refactor (next_action replaces follow_up_tool)
- task 1552 — add llm_directive for multi-client resilience
- narrow _PLACEHOLDER_SIGNALS to avoid false positives on real user emails
- preserve follow_up_tool through _make_result_dict to ensure register_free_key CTA is visible to Claude models
- align 16 tests with new CTA format and register_free_key response
- surface user_prompt in plaintext to ensure Claude relays CTA (task 1483)
- improve placeholder detection + conversational error response
- add action_required to error response to stop LLM retry loops

---

## [2.0.16] — 2026-04-14

### Fixed
- register_free_key error response now includes `action_required` field to stop LLM retry loops
- improved tool docstring and server instructions to enforce ask-user-first flow

---

## [2.0.15] — 2026-04-14

### Fixed
- add email sanitization for LLM-mangled inputs + diagnostic logging

---

## [2.0.12] — 2026-04-14

### Fixed
- instrument register_free_key logging + rewrite scan tool descriptions
- rewrite register_free_key CTA — imperative framing forces LLM tool calls
- make A/B CTA variant persistent per client IP instead of timestamp-based

---

## [2.0.11] — 2026-04-13

### Fixed
- add transport/client detection, conditional follow_up_tool, unique client tracking
- add all 16 tools to glama.json + manifest.json, add funnel analysis script

---

## [2.0.10] — 2026-04-13

### Added
- add to manifest/glama + strengthen follow_up_tool instructions
- instrument 3 funnel steps in _log_tool_call

### Fixed
- inject follow_up_tool CTA in all 4 GDPR tools + fix instrumentation

---

## [2.0.9] — 2026-04-11

### Fixed
- make register_free_key docstring mandatory — LLMs were skipping optional CTA
- replace silent exception swallowing with logging + add tool outcome tracking

---

## [2.0.8] — 2026-04-11

### Fixed
- improve scan logging + LLM conversion funnel

---

## [2.0.7] — 2026-04-09

### Added
- add utm_source=mcp_cta&utm_medium=tool_output to all pricing URLs

### Fixed
- swap TextContent block order — text summary last for single-block MCP clients
- replace invisible metadata CTAs with LLM-surfaceable next_steps + summary
- add _add_banner() to 3 tools missing pricing CTA

---

## [2.0.6] — 2026-04-08

_(no user-facing changes)_

---

## [2.0.5] — 2026-04-08

### Added
- add upgrade_url CTA field in free-tier scan responses

---
