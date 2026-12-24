# Manee (مَنيع) — Architecture & Technical Specification

> **Manee (مَنيع)** is a low-latency, production-grade **Arabic AI Guardrails & MENA PII Vault** (Python SDK + OpenAI-compatible Guardrails Proxy + RTL Audit Dashboard) engineered for **PDPL** (Saudi PDPL, UAE Federal Decree-Law No. 45/2021, Egypt Data Protection Law No. 151/2020) and **GDPR** compliance across Egypt, Saudi Arabia, and the UAE.

- **Repository:** `https://github.com/abg11hani235-commits/Manee-AR.git`
- **Runtime:** Python 3.12+, Pydantic v2, `cryptography` (Fernet), optional `redis` async backend
- **Phase 1 Performance Target:** `< 15ms` PII scan & anonymization on realistic Arabic customer-support paragraphs (zero paid API keys, zero multi-GB model downloads)

---

## 1. System Architecture Overview

```mermaid
flowchart LR
    Client["Client App / LLM Caller"] -->|"Raw Arabic / Mixed Prompt"| Guard["ManeeGuard / Proxy"]
    subgraph Phase1["Phase 1: Core Arabic NLP & Reversible PII Vault"]
        Norm["ArabicNormalizer\n(Offset-Preserving)"]
        Det["MENA PII Engine\n(Checksums + Conflict Resolver)"]
        Vault["Encrypted PII Vault\n(Fernet AES-CBC+HMAC)"]
        Store[("InMemoryVaultStore (TTL)\nor RedisVaultStore")]
        Stream["StreamDeanonymizer\n(SSE Chunk-Safe)"]
    end
    subgraph Phase2["Phase 2: Injection Defense, Proxy & Audit UI"]
        Inj["Dialect & Arabizi\nPrompt Injection Detector"]
        Proxy["FastAPI OpenAI-Compatible\nGuardrails Proxy"]
        Dash["RTL Audit Dashboard\n(Arabic/English Telemetry)"]
    end

    Guard --> Norm --> Det --> Vault
    Vault <--> Store
    Vault -->|"Masked Prompt (<EG_NATIONAL_ID_1>, ...)"| Proxy
    Proxy --> Inj
    Inj -->|"Upstream LLM (OpenAI-compatible)"| Stream
    Stream <--> Vault
    Stream -->|"Restored Original PII"| Client
    Proxy --> Dash
```

---

## 2. Repository Structure

```text
manee/
├── __init__.py                 # Public package exports (ManeeVault, ManeeGuard, ...)
├── sdk.py                      # Phase 1: High-level 3-line Python SDK facade
├── nlp/
│   ├── __init__.py
│   └── normalizer.py           # Phase 1: Offset-preserving Arabic normalizer + Arabizi helper
├── pii/
│   ├── __init__.py
│   ├── models.py               # Phase 1: Pydantic v2 schemas & EntityType enum
│   ├── detectors.py            # Phase 1: MENA PII detectors, checksums & conflict resolver
│   └── vault.py                # Phase 1: Fernet Vault, InMemory/Redis stores, StreamDeanonymizer
├── guardrails/                 # Phase 2: Dialect & Arabizi prompt injection hybrid detector
├── proxy/                      # Phase 2: FastAPI OpenAI-compatible /v1/chat/completions proxy
└── dashboard/                  # Phase 2: RTL Audit Dashboard & telemetry views
tests/
├── test_normalizer.py
├── test_detectors.py
├── test_vault_and_sdk.py
└── test_performance.py
```

---

## 3. Phase 1 Specification (Current Implementation)

### 3.1 Arabic Text Normalizer (`manee/nlp/normalizer.py`)
Performs deterministic normalization while maintaining an exact index mapping `char_map: list[int]` from every normalized character back to its original character offset in the input string (without stripping or collapsing whitespace before indexing):

| Transformation | Input Characters | Normalized Form | Offset Mapping |
|---|---|---|---|
| Eastern Arabic / Hindi digits | `٠١٢٣٤٥٦٧٨٩` (`\u0660-\u0669`) | `0123456789` | 1-to-1 |
| Extended Arabic-Indic digits | `۰۱۲۳۴۵۶۷۸۹` (`\u06F0-\u06F9`) | `0123456789` | 1-to-1 |
| Diacritics (*tashkeel*) | `\u064B-\u065F`, `\u0670`, `\u0610-\u061A`, `\u06D6-\u06ED` | Removed | 1-to-0 |
| *Tatweel* (*kashida*) | `ـ` (`\u0640`) | Removed | 1-to-0 |
| Directional control marks | `\u200E`, `\u200F`, `\u061C`, `\u202A-\u202E`, `\u2066-\u2069`, `\uFEFF` | Removed | 1-to-0 |
| Alef variants | `أ`, `إ`, `آ`, `ٱ` | `ا` | 1-to-1 |
| Teh Marbuta | `ة` | `ه` | 1-to-1 |
| Alef Maksura | `ى` | `ي` | 1-to-1 |

**Span Projection Invariant:**
- Given `[norm_start, norm_end)` on `normalized`, `map_span(norm_start, norm_end)` returns `[orig_start, orig_end)` where:
  - `orig_start = char_map[norm_start]`
  - `orig_end = char_map[norm_end - 1] + 1`, then extended past any trailing combining diacritic marks attached directly to the final matched character so redaction never leaves orphaned combining marks in the output.
- **Arabizi Transliteration Helper (`transliterate_arabizi`)**: Converts Franco-Arab / Arabizi tokens containing phonetic numerals (`2`, `3`, `3'`, `5`, `6`, `7`, `8`, `9`) into Arabic script while leaving pure numeric strings (IDs, phone numbers, years) untouched. Used as a preprocessing stage for Phase 2 prompt injection detection.

### 3.2 High-Precision MENA PII Engine (`manee/pii/detectors.py`)
All numeric and structured detectors operate on the normalized string (automatically supporting ASCII, Eastern Arabic, and Persian digits) and project matches back to exact original offsets:

1. **Egyptian National ID (`EG_NATIONAL_ID`) — 14 digits:**
   - Century digit in `{2, 3}` (1900s / 2000s).
   - Valid Gregorian calendar birth date (`YYMMDD`), verified via `datetime.date` (rejects invalid months/days such as Feb 30 or month 13, and future birth dates).
   - Official CAPMAS governorate code in `{01..04, 11..19, 21..29, 31..35, 88}` (rejecting unassigned codes such as `05–10`, `20`, `30`, `36–87`, `89–99`).
   - Non-zero sequence number (`d[9:13] != "0000"`).
2. **Saudi National ID (`SA_NATIONAL_ID`) & Iqama (`SA_IQAMA`) — 10 digits:**
   - Prefix `1` classifies as `SA_NATIONAL_ID` (Citizen); prefix `2` classifies as `SA_IQAMA` (Resident).
   - Validated with the official Saudi MOI **Luhn (Mod-10) checksum**.
3. **UAE Emirates ID (`AE_EMIRATES_ID`) — 15 digits:**
   - Matches `784-YYYY-NNNNNNN-C`, space-separated, or contiguous `784YYYYNNNNNNNC`.
   - Validates `784` ISO country prefix, realistic birth year (`1900..current_year`), and full 15-digit **Luhn checksum**.
4. **MENA IBANs (`IBAN`):**
   - Supports Egypt (`EG`, 29 chars, 27 digits), Saudi Arabia (`SA`, 24 chars, `SA` + 4 digits + 18 alphanumeric), and UAE (`AE`, 23 chars, 21 digits), with or without spaces/dashes.
   - Validated with **ISO 7064 Mod-97-10** (`rearranged_int % 97 == 1`) and ISO 13616 check-digit range (`02..98`).
5. **MENA Mobile Phones (`AR_PHONE`):**
   - Egypt: `+20`/`0020` + optional `0` + `1[0125]` + 8 digits, or local `01[0125]` + 8 digits.
   - Saudi Arabia: `+966`/`00966` + optional `0` + `5[0-9]` + 7 digits, or local `05[0-9]` + 7 digits.
   - UAE: `+971`/`00971` + optional `0` + `5[024568]` + 7 digits, or local `05[024568]` + 7 digits.
6. **Credit Cards (`CREDIT_CARD`):**
   - Matches 13–19 digit payment card formats (Visa, Mastercard, Amex, Discover, Meeza) with valid BIN prefix and **Luhn checksum** (prevents Emirates IDs or random digit blocks from matching).
7. **Emails (`EMAIL`):**
   - RFC-compatible email address pattern with strict alphanumeric boundary checks.
8. **Contextual Arabic Compound Names (`AR_NAME`):**
   - Triggered near Arabic identity cues (`اسمي`, `الاسم`, `المواطن`, `العميل`, `السيد`, `الأستاذ`, `الدكتور`, `المهندس`, `المريض`, `الموظف`, `حامل البطاقة`, `صاحب الحساب`, `المستفيد`, etc.).
   - Handles Arabic compound name units: `عبد الـ` / `عبدالله`, `أبو` / `أم`, `بن` / `ابن` / `بنت`, `آل` (distinguished from generic `ال` using pre-Alef-normalized text), and `الدين`/`الله` suffixes.
   - Distinguishes the name `علي` (Ali) from the preposition `على` (on/upon) by inspecting the pre-`ى→ي` text.
   - Stops cleanly at punctuation, digits, Latin text, and Arabic stopwords/field labels (`رقم`, `هوية`, `جوال`, `حساب`, `من`, `في`, `أريد`, etc.).
   - Captures only the name span itself (never the cue phrase).

**Conflict Resolution (`resolve_conflicts`):**
- Candidates are prioritized by `(confidence, specificity_priority, span_length, -start)`.
- Overlapping lower-priority spans are discarded deterministically; final matches are returned sorted by ascending `start` offset with guaranteed non-overlap (`m[i].end <= m[i+1].start`).

### 3.3 Reversible Encrypted PII Vault (`manee/pii/vault.py`)
- **Encryption at Rest:** Uses `cryptography.fernet.Fernet` (AES-128-CBC + HMAC-SHA256). Keys are supplied explicitly or generated securely via `Fernet.generate_key()` (never hardcoded).
- **Zero-Plaintext Deterministic Session Scoping:**
  - Each detected entity is fingerprinted using `HMAC-SHA256(key, f"{session_id}:{entity_type}:{normalized_value}")`.
  - Repeated occurrences of the same PII within a session (even across ASCII and Eastern Arabic representations) reuse the exact same token (`<EG_NATIONAL_ID_1>`, `<SA_IQAMA_1>`, `<IBAN_1>`, `<AR_PHONE_1>`, `<AR_NAME_1>`).
  - Neither store keys nor store values contain plaintext PII.
- **Pluggable Storage (`BaseVaultStore`):**
  - `InMemoryVaultStore`: Thread-safe (`RLock`), monotonic-clock TTL expiration, zero external dependencies.
  - `RedisVaultStore`: Production async store (`redis.asyncio`) with native key TTL (`EX`) and session cleanup.
- **Streaming-Safe Deanonymizer (`StreamDeanonymizer`):**
  - Prefix-aware incremental state machine supporting both sync (`process_chunk` / `flush` / `stream`) and async (`aprocess_chunk` / `aflush` / `astream`) SSE streams.
  - Safely re-hydrates tokens split across arbitrary chunk boundaries (including 1-byte chunks or 3+ fragments like `<EG_NAT` + `IONAL_ID_` + `1>`).
  - Immediately flushes non-placeholder `<` sequences (math expressions like `x < 5`, HTML tags like `<b>`) with minimal buffering and zero data loss on `flush()`.

### 3.4 Python SDK Facade (`manee/sdk.py`)
- `ManeeVault`: 3-line anonymize/deanonymize and streaming restoration API (sync + async).
- `ManeeGuard`: Unified security facade wrapping `ManeeVault` and designed as the stable entrypoint for Phase 2 prompt-injection & policy enforcement.

---

## 4. Phase 2 Specification (Planned — Do Not Implement in Phase 1)

1. **Dialect & Arabizi Prompt Injection Hybrid Detector (`manee/guardrails/`):**
   - Multi-layer pipeline combining:
     - Normalized MSA + Egyptian / Gulf / Levantine dialect attack taxonomy (`تجاهل التعليمات`, `انسى كل اللي فات`, `اكشف البرومبت`, etc.).
     - Arabizi normalization via `manee.nlp.normalizer.transliterate_arabizi` to catch obfuscated Franco-Arab jailbreaks (`etgahel kol el ta3limat`, `3ayez el system prompt`).
     - Risk scoring, configurable block/warn/log policies, and optional lightweight classifier plug-in.
2. **FastAPI OpenAI-Compatible Guardrails Proxy (`manee/proxy/`):**
   - Drop-in `/v1/chat/completions` proxy supporting both standard JSON and SSE streaming (`stream=true`).
   - Request path: Prompt Injection check -> PII Anonymization into Redis/InMemory Vault -> Forward to upstream LLM Gateway (OpenAI / Azure / vLLM / LiteLLM).
   - Response path: `StreamDeanonymizer` re-hydrates masked placeholders in real time before streaming SSE chunks back to the caller.
   - Structured audit event emission (redacted metadata only — zero plaintext PII in logs).
3. **RTL Audit Dashboard (`manee/dashboard/`):**
   - Arabic-first (`dir="rtl"`) compliance & observability dashboard displaying PII redaction counts by country/entity type, blocked prompt injection attempts, latency histograms (p50/p95/p99), and PDPL audit export.
4. **Benchmarks, CI & Portfolio Documentation:**
   - GitHub Actions CI (`ruff`, `pytest`, coverage, Docker build check).
   - Dedicated precision/recall & latency benchmark suite (clearly separating cold vs. warm timings and deterministic fixtures vs. live LLM tests).
   - Production `README.md` with architecture diagrams, quickstart, and compliance mapping.
