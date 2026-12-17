# Maskly

A PII-detection and redaction proxy for LLM chat requests. Every message sent
through Maskly is scanned for emails, phone numbers, Aadhaar numbers, PAN
numbers, credit cards, AWS keys, and private keys; depending on policy, a
request is passed through unchanged, redacted (with values restored in the
reply), or blocked outright — before it ever reaches the upstream LLM.

## Architecture

- **`app/`** — a FastAPI proxy exposing an OpenAI-compatible
  `/v1/chat/completions` endpoint. It detects PII (`app/detectors/`), applies
  policy (`app/policy.py`), redacts with a shared vault across the whole
  conversation, forwards to a pluggable upstream (a mock echo by default, or
  a real OpenAI/Anthropic-compatible API), restores placeholders in the
  reply, and logs one audit entry per request (`app/audit.py`, entity-type
  counts only — never raw content).
- **`dashboard/`** — a Streamlit app combining a chat UI and an audit
  dashboard in one page, both talking to the proxy over HTTP (the audit
  dashboard via `/audit/summary` and `/audit/events`, so it works even when
  the dashboard and proxy run on different hosts, e.g. the proxy on Render
  and the dashboard on Streamlit Community Cloud).

  ![Uploading image.png…]()


## Run it locally

```bash
pip install -r requirements.txt

# Terminal 1: the proxy
uvicorn app.main:app --port 8000

# Terminal 2: the dashboard
streamlit run dashboard/app.py
```

Open the Streamlit URL it prints. By default the proxy runs against a mock
upstream (no API key needed) — set `UPSTREAM=real` plus `PROVIDER` and the
relevant API key env vars (see `.env.example`) to use a real LLM.

Run the tests with `pytest`.

## Deploying

Streamlit Community Cloud only runs the Streamlit script itself — it won't
also host the separate FastAPI proxy. Deploy the two pieces separately:

**1. The proxy**, on any host that runs a Python web service (e.g.
[Render](https://render.com), free tier):

- New Web Service → connect this GitHub repo
- Build command: `pip install -r requirements.txt`
- Start command: `uvicorn app.main:app --host 0.0.0.0 --port $PORT`
- Note the resulting URL (e.g. `https://maskly-proxy.onrender.com`)

**2. The dashboard**, on [Streamlit Community Cloud](https://share.streamlit.io):

- Sign in with GitHub, click "Create app", pick this repo and branch, and
  set the main file path to `dashboard/app.py`
- Under the app's Settings → Secrets, add:
  ```toml
  PROXY_URL = "https://maskly-proxy.onrender.com"
  ```
- Deploy — the dashboard picks up `PROXY_URL` from secrets automatically

Note: the audit log is a local SQLite file, so it resets whenever the proxy
host restarts the container (e.g. after a free-tier idle sleep).
