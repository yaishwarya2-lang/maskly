# Maskly

![Python](https://img.shields.io/badge/python-3.11-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-proxy-009688)
![Tests](https://img.shields.io/badge/tests-pytest-brightgreen)
![Status](https://img.shields.io/badge/status-portfolio%20project-lightgrey)

**An LLM data-leak prevention gateway.** It sits between employees and an AI model, blocks or redacts sensitive data (Aadhaar, PAN, cards, keys, emails, phones) before it leaves the company, restores it in the reply, and logs every decision without storing the raw values.

> Let employees use AI freely, while sensitive data never leaves the company.

**Jump to:** [Problem](#the-problem) · [How it works](#how-it-works) · [Phases](#what-we-built-phase-by-phase) · [Try it](#try-it-in-5-minutes) · [Results](#results) · [PM view](#ai-product-manager-view) · [Limits](#known-limitations)

---

## The problem

Support agents paste whole tickets into public chatbots to draft replies faster. Each ticket can carry names, phones, emails, PAN, Aadhaar and card numbers. Once pasted, it can't be pulled back, and the company has no record it happened. That is a compliance risk under India's DPDP Act, GDPR and PCI-DSS.

Banning AI doesn't work, because people use it anyway (shadow AI). maskly keeps the productivity and removes the risk.

## How it works

Two actions cover most cases:

| Action | When | What happens |
|---|---|---|
| **Block** | Aadhaar, PAN, card number, AWS key, private key | Request stops. Nothing reaches the LLM. The user sees the category, never the value. |
| **Redact** | Email, phone | Value is swapped for `<EMAIL_1>`. The LLM sees the placeholder. The reply is restored with the real value. |

A third action, **warn**, lets a request through and only logs it.

### Request flow

```mermaid
flowchart TD
    A[Employee prompt] --> B["Detectors<br/>Phase 1: regex + checksums"]
    B --> C["Policy engine<br/>Phase 2: block, redact, warn"]
    C -->|block| X["Blocked message<br/>HTTP 400, category only"]
    C -->|redact or allow| D["Redactor + vault<br/>Phase 2: placeholders in memory"]
    D --> E["FastAPI proxy + LLM<br/>Phase 3: LLM sees placeholders"]
    E --> F["Restore<br/>Phase 2: real values back"]
    F --> G[Reply to employee]
    G -.-> H[("Audit log + dashboard<br/>Phase 4: types and counts only")]
    X -.-> H
    I["Eval harness<br/>Phase 5: offline scores"] -.-> B
```

### One request, step by step

```mermaid
sequenceDiagram
    participant E as Employee
    participant M as maskly proxy
    participant L as LLM
    E->>M: Email rahul@x.com about the refund
    M->>M: Detect EMAIL, policy says redact
    M->>L: Email #lt;EMAIL_1#gt; about the refund
    L-->>M: I will write to #lt;EMAIL_1#gt; today
    M->>M: Restore from the in-memory vault
    M-->>E: I will write to rahul@x.com today
    M->>M: Audit log (types and counts only)
```

### Why validation matters

A 12-digit number isn't always an Aadhaar. maskly confirms candidates with the real validation rules:

| Type | Check | Effect |
|---|---|---|
| Aadhaar | Built-in check digit | Order IDs and random 12-digit numbers are ignored |
| Card | Built-in check digit | Random 16-digit numbers are ignored |
| PAN | Format and holder-type letter | Look-alike strings are ignored |

---

## What we built, phase by phase

<details open>
<summary><b>Phase 1: Detection</b> (<code>app/detectors/</code>)</summary>

Regex finds candidates for 7 entity types, and validators (check-digit and format rules) confirm them. Overlapping findings are merged by priority, and every finding carries exact `start`/`end` offsets.
</details>

<details>
<summary><b>Phase 2: Policy and redactor</b> (<code>app/policy.py</code>, <code>app/redactor.py</code>, <code>policy/policy.yaml</code>)</summary>

A YAML rulebook maps each type to block, redact or warn, and the strictest action wins (unknown types fail closed to block). The redactor swaps values for placeholders right to left, keeps a per-request in-memory vault, and restores the reply without crashing on dropped or invented placeholders.
</details>

<details>
<summary><b>Phase 3: FastAPI proxy</b> (<code>app/main.py</code>, <code>app/proxy.py</code>)</summary>

An OpenAI-compatible `/v1/chat/completions` endpoint scans every message, shares one vault across them, and forwards only cleaned text to a pluggable upstream (mock for tests, real API via `.env`). Any detection error returns HTTP 500 and sends nothing upstream (fail closed).
</details>

<details>
<summary><b>Phase 4: Audit log and dashboard</b> (<code>app/audit.py</code>, <code>dashboard/app.py</code>)</summary>

Each request writes one SQLite row (user, action, entity type counts, latency) through a function that accepts no free-text field, so raw values can't be logged. A Streamlit page shows chat, block and redaction rates, top entity types and recent events.
</details>

<details>
<summary><b>Phase 5: Evaluation</b> (<code>eval/</code>)</summary>

A seeded synthetic dataset of positives, look-alikes and evasions is scored per entity type (precision, recall, F1) with latency. A naive baseline without validators runs alongside, so the value of the checksums is measured.
</details>

---

## Try it in 5 minutes

```bash
# 1. Setup
python -m venv .venv
.venv\Scripts\activate          # Windows (use source .venv/bin/activate on Mac/Linux)
pip install -e .

# 2. Run the tests
python -m pytest -q

# 3. Start the proxy (mock LLM, no API key needed)
uvicorn app.main:app

# 4. In a second terminal: chat UI + audit dashboard
streamlit run dashboard/app.py
```

Set `UPSTREAM=real` and add your key in `.env` to use a real model. Keep `.env` and `*.db` out of git.

<details>
<summary><b>Things to type in the chat UI</b></summary>

| Type this | Expect |
|---|---|
| `Email rahul@x.com about the refund` | Normal reply with the real email restored (the LLM saw `<EMAIL_1>`) |
| `My PAN is ABCPE1234F` | Blocked, category `PAN` |
| `Order ID 123456789012` | Passes through, because it fails the Aadhaar checksum |
| Two messages, PAN in the second | Blocked, because every message is scanned |

Use the **X-User-Id** box in the sidebar to simulate different agents, then click **Refresh** on the dashboard.
</details>

<details>
<summary><b>Check the privacy promise yourself</b></summary>

After sending a few test prompts, this should print nothing:

```bash
findstr /i "ABCPE1234F rahul" audit.db      # Windows
grep -i "ABCPE1234F\|rahul" audit.db        # Mac/Linux
```
</details>

## Results

Run the harness and paste the tables here:

```bash
python eval/generate_dataset.py
python eval/run_eval.py --detector regex
python eval/run_eval.py --detector naive
```

| Metric | maskly (with validators) | Naive regex |
|---|---|---|
| Recall (structured types) | _fill in_ | _fill in_ |
| False-positive rate on look-alikes | _fill in_ | _fill in_ |
| Mean latency per prompt | _fill in_ | _fill in_ |
| Evasions caught | _fill in_ (mostly a known limit) | _fill in_ |

---

## AI product manager view

<details open>
<summary><b>Key points</b></summary>

| Lens | Takeaway |
|---|---|
| **User and pain** | Support agents want AI speed. Security and compliance teams want control. Both are served, not traded off. |
| **Core trade-off** | Too strict and employees return to shadow AI. Too loose and data leaks. Redact keeps AI useful for low-risk data, and block is reserved for items where one leak is serious. |
| **Product decisions** | Policy lives in YAML so compliance can change rules without a deploy. The OpenAI-compatible endpoint means tools only change a base URL. |
| **Trust by design** | Fail closed on errors. The audit log can't hold raw values. The vault is never persisted. |
| **Success metrics** | Recall (leaks caught), false-positive rate (annoyance), added latency, and percent of AI traffic routed through the gateway. |
| **Build vs buy** | Enterprise DLP tools are heavier and not built for LLM chat traffic. maskly shows the same architecture, lightweight and India-aware (Aadhaar, PAN, +91). |
| **Rollout idea** | Start in warn-only mode to measure real traffic, then enable redact, then block for government IDs and keys. |
| **Next bets** | Name detection (NER), per-role policies, real authentication, streaming responses. |
</details>

## Known limitations

- **Names aren't detected.** Regex can't find people's names. NER (for example Presidio) is planned.
- **Obfuscation slips through.** Text like "john at gmail dot com" or split digits isn't caught.
- **Only routed traffic is protected.** Someone using an AI tool directly bypasses the proxy.
- **User ID is self-declared** in the demo. Production needs real authentication.
- **Single process and SQLite**, which is fine for a demo or small team.

## Project structure

```
maskly/
├── app/
│   ├── detectors/        # base.py, regex_detector.py, validators.py
│   ├── policy.py         # strictest-wins decisions
│   ├── redactor.py       # placeholders, vault, restore
│   ├── proxy.py          # mock and real upstream
│   ├── audit.py          # SQLite log, no raw values
│   └── main.py           # FastAPI app
├── policy/policy.yaml    # block / redact / warn rules
├── dashboard/app.py      # Streamlit chat + audit dashboard
├── eval/                 # dataset, run_eval.py, results
└── tests/                # pytest suite
```

## Data used

All test data is **synthetic**: generated Aadhaar-style numbers, test card numbers, and made-up emails. No real personal data or keys are in this repo.
