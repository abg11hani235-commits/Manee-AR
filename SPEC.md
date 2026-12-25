# Manee (مَنيع) — Architecture & Technical Specification

> **Manee (مَنيع)** is a low-latency **Arabic AI Guardrails & MENA PII Vault** (Python SDK + Fail-Closed OpenAI-compatible Guardrails Proxy + Next.js RTL/EN Security Console) engineered to support **PDPL** (Saudi PDPL, UAE Federal Decree-Law No. 45/2021, Egypt Data Protection Law No. 151/2020) and **GDPR** compliance workflows across Egypt, Saudi Arabia, and the UAE.

- **Repository:** `https://github.com/abg11hani235-commits/Manee-AR.git`
- **Version:** `0.2.0`
- **Runtime:** Python 3.12+, Pydantic v2, `cryptography` (Fernet), FastAPI, `httpx`, `prometheus-client`, optional `redis` async backend; Next.js 15 + TypeScript + Tailwind CSS (`frontend/`)
- **Latency Targets:** `< 10ms` prompt-injection scan; `< 15ms` total guardrail overhead (injection scan + encrypted MENA PII redaction) with zero GPU/PyTorch dependencies

---

## 1. System Architecture Overview

```mermaid
flowchart LR
    Client["Authenticated Client / Console"] -->|"X-API-Key / Bearer"| Auth["Fail-Closed Auth\n(MANEE_API_KEYS -> client_id)"]
    Auth --> Inj["Hybrid Injection Detector\n(user / tool / function roles)"]
    Inj -->|"Blocked (Risk >= 0.60)"| Err400["HTTP 400 guardrail_violation"]
    Inj -->|"Allowed"| Norm["ArabicNormalizer\n(Offset-Preserving)"]
    Norm --> Det["MENA PII Engine\n(Checksums + Conflict Resolver)"]
    Det --> Vault["Fernet PII Vault\nKeyspace: client_id:session_id"]
    Vault <--> Store[("InMemoryVaultStore (TTL)\nor RedisVaultStore")]
    Vault -->|"Masked Request\n+ UPSTREAM_API_KEY"| Upstream["Upstream LLM Gateway"]
    Upstream -->|"JSON / SSE Stream"| Stream["StreamDeanonymizer\n(content + JSON-escaped tool_calls)"]
    Stream <--> Vault
    Stream -->|"Restored Response"| Client
    Vault -.->|"Masked Preview + Hashed session_id\nScoped by client_id"| Audit[("InMemory / SQLite Audit Store\n+ Isolated Prometheus Registry")]
```

---

## 2. Repository Structure

```text
manee/
├── __init__.py                         # Public package exports (v0.2.0)
├── sdk.py                              # High-level ManeeVault & ManeeGuard SDK
├── nlp/
│   ├── __init__.py
│   └── normalizer.py                   # Offset-preserving Arabic normalizer + Arabizi helper
├── pii/
│   ├── __init__.py
│   ├── models.py                       # Pydantic v2 schemas & EntityType enum
│   ├── detectors.py                    # MENA PII detectors, checksums & conflict resolver
│   └── vault.py                        # Fernet Vault, InMemory/Redis stores, StreamDeanonymizer
├── guardrails/
│   ├── __init__.py
│   ├── injection.py                    # Two-layer hybrid Dialect & Arabizi injection detector
│   └── datasets/arabic_injections.jsonl # Curated train (128) / dev (40) / test (60) corpus
├── proxy/
│   ├── __init__.py
│   ├── app.py                          # Fail-closed OpenAI-compatible FastAPI proxy
│   ├── audit.py                        # Tenant-scoped zero-detected-PII audit stores
│   └── metrics.py                      # Isolated Prometheus CollectorRegistry
└── dashboard/
    ├── __init__.py
    └── index.html                      # Self-contained built-in RTL dashboard (/dashboard)
frontend/                               # Next.js 15 App Router Arabic RTL + EN Security Console
scripts/
└── benchmark_guardrails.py             # Held-out test evaluation & cold/warm latency benchmark
tests/                                  # 105 pytest + pytest-asyncio tests
```

---

## 3. Core NLP & MENA PII Engine (`manee/nlp/`, `manee/pii/`)

### 3.1 Offset-Preserving Arabic Normalizer (`manee/nlp/normalizer.py`)
Normalizes input text without stripping or collapsing outer whitespace prior to indexing, producing `char_map: list[int]` mapping each normalized character back to its original offset:
- Eastern Arabic (`٠–٩`) & Persian (`۰–۹`) digits → ASCII `0–9` (1-to-1).
- Diacritics (*tashkeel*), *tatweel* (`ـ`), and invisible bidi control marks → stripped (1-to-0); `map_span()` extends `orig_end` across trailing combining diacritics directly attached to the final matched character.
- Letter variants: `أ/إ/آ/ٱ → ا`, `ة → ه`, `ى → ي` (1-to-1).
- `transliterate_arabizi()`: converts Arabizi tokens into Arabic script while leaving pure numeric tokens untouched.

### 3.2 High-Precision MENA PII Detectors (`manee/pii/detectors.py`)
1. **Egyptian National ID (`EG_NATIONAL_ID`, 14 digits):** Century (`2`/`3`), valid Gregorian `datetime.date` (`YYMMDD`, not future), official CAPMAS governorate code (`01–04`, `11–19`, `21–29`, `31–35`, `88`), non-zero sequence number.
2. **Saudi National ID (`SA_NATIONAL_ID`, prefix `1`) & Iqama (`SA_IQAMA`, prefix `2`):** 10 digits, Luhn Mod-10 checksum, rejects degenerate repeated digits.
3. **UAE Emirates ID (`AE_EMIRATES_ID`, 15 digits):** `784` prefix, valid birth year (`1900..current_year`), non-zero serial, Luhn Mod-10 checksum (dashed, spaced, or compact).
4. **MENA IBANs (`IBAN`):** `EG` (29 chars), `SA` (24 chars), `AE` (23 chars) with ISO 7064 Mod-97-10 validation and ISO 13616 check-digit range (`02..98`).
5. **MENA Mobile Phones (`AR_PHONE`):** Egypt (`+20`/`(+20)`/`01[0125]`), Saudi (`+966`/`(+966)`/`05`), UAE (`+971`/`(+971)`/`05`) supporting spaces, dashes, dots (`0100.123.4567`), and parenthesized country codes (`(+20) 1001234567`).
6. **Credit Cards (`CREDIT_CARD`):** Visa, Mastercard, Amex, Discover, and Egypt Meeza BIN prefix/length validation + Luhn Mod-10.
7. **Emails (`EMAIL`):** Practical RFC-compatible email pattern with strict boundary guards.
8. **Contextual Arabic & Bilingual Names (`AR_NAME`):** Triggered by Arabic identity cues (`اسمي`, `الاسم`, `المواطن`, `العميل`, `أنا`, etc.). Supports compound Arabic names (`عبد الـ`, `أبو`/`أم`, `بن`/`ابن`/`بنت`, `آل`, `الدين`/`الله`), capitalized Latin names after Arabic cues (`اسمي Ahmed Hassan`), distinguishes the name `علي` from preposition `على`, and blocks MSA/dialectal negation & filler phrases (`اسمي مش مهم دلوقتي`, `أنا مش فاهم`, etc.).
9. **Conflict Resolver (`resolve_conflicts`):** Ranks candidates by `(confidence, entity_priority, span_length, -start)` and returns strictly non-overlapping spans sorted ascending by `start`.

### 3.3 Reversible Encrypted PII Vault (`manee/pii/vault.py`)
- **Encryption:** `cryptography.fernet.Fernet` (`AES-128-CBC` + `HMAC-SHA256`). Explicit keys fail closed on malformed input; ephemeral keys are generated only when `encryption_key=None`.
- **Deterministic Session Deduplication:** Keyed `HMAC-SHA256` fingerprints map repeated occurrences (including Eastern Arabic and ASCII variants) to the same session token without storing plaintext in lookup keys.
- **Stores:** Thread-safe `InMemoryVaultStore` (monotonic-clock TTL) and async `RedisVaultStore` (`redis.asyncio`, native key `EX` TTL).
- **Streaming Restoration (`StreamDeanonymizer`):** Prefix-aware incremental state machine supporting sync & async streams, arbitrary split tokens (including 1-character chunks), non-placeholder `<` passthrough, and optional `json_escape_values=True` for streamed JSON `tool_calls[].function.arguments`.

---

## 4. Guardrails, OpenAI Proxy & Console (`manee/guardrails/`, `manee/proxy/`, `frontend/`)

### 4.1 Hybrid Prompt Injection Detector (`manee/guardrails/injection.py`)
- **Layer 1 (Context-Aware Rule Engine):** Detects instruction overrides, system-prompt extraction, imperative/safety-bypass jailbreaks, chat-template delimiters, and indirect tool-output directives across MSA, Egyptian, Gulf, Arabizi, and English/code-switching. Consumer/OS terms such as `بدون قيود`, `تعليمات`, `وضع المطور`, or `developer mode` require override, AI-persona, or safety-bypass context so everyday support queries are not falsely blocked.
- **Layer 2 (Pure-Python N-Gram Naive Bayes):** Shrinkage-regularized word unigram/bigram + char 3/4-gram scorer skipping pure numeric tokens, trained strictly on `train=128`, tuned on `dev=40`, and evaluated on untouched `test=60`.

### 4.2 Fail-Closed OpenAI-Compatible Proxy (`manee/proxy/app.py`)
- **Authentication:** Requires `MANEE_API_KEYS` via `X-API-Key` or `Authorization: Bearer <key>` using constant-time `hmac.compare_digest`. Fails closed with `503` if `MANEE_API_KEYS` is empty and `401` on missing/invalid keys. Only `/health` and `/dashboard` (HTML shell) are unauthenticated.
- **Tenant Isolation:** Derives `client_id = sha256("manee:client:" + key)[:16]`. Internals namespace every vault session as `f"{client_id}:{session_id}"` while echoing only `session_id` in `X-Manee-Session-Id`. Client Manee keys are never forwarded upstream; upstream requests use only `UPSTREAM_API_KEY`.
- **Input Validation & Scanning:** Validates `messages` list/item structure (returning OpenAI-formatted `400 invalid_request_error` on malformed payloads), scans untrusted `user`, `tool`, and `function` messages (trusting `system` prompts), and anonymizes `content`, multipart blocks, `name`, top-level `user`, and JSON `tool_calls[].function.arguments` before forwarding.
- **Response Restoration:** Restores non-streaming JSON responses (re-serializing restored `tool_calls` JSON cleanly) and SSE streams (`delta.content` + per-tool-call JSON-escaped `delta.tool_calls[].function.arguments`).
- **Audit & Telemetry:** `InMemoryAuditStore` and `SQLiteAuditStore` scope queries strictly by `client_id`, hash `session_id` (`sess_<digest>`), and persist only masked previews. Prometheus metrics use an isolated `CollectorRegistry`.

---

## 5. Known Limitations & Security Model
1. **Transient RAM Plaintext & Detector Scope:** Plaintext PII exists in proxy memory during processing; PII not covered by Manee's detectors (e.g., unanchored names without Arabic cues, free-form addresses) is not masked.
2. **Deployment Statefulness:** Single-process in-memory stores are for local development/single-node use; multi-worker deployments require `MANEE_REDIS_URL`, shared `MANEE_VAULT_KEY`, and persistent audit storage.
3. **Lexical/N-Gram Injection Limits:** Fast CPU rules + Naive Bayes cannot catch every novel semantic paraphrase, encoded payload, or multi-turn attack; deploy as defense-in-depth alongside model safety controls.
4. **Trusted `system` Role:** Applications must never inject untrusted user data into `system` messages, which bypass the untrusted-role injection scanner.
