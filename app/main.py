import time
from collections import Counter

from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from app.audit import get_events, get_summary, log_event
from app.policy import load_policy
from app.proxy import BlockedError, build_upstream_messages, get_upstream
from app.redactor import restore

app = FastAPI()
POLICY = load_policy()

# Caps worst-case detection latency per request: the regex-based detectors
# (EMAIL in particular) are not linear in input size in the worst case, so an
# unbounded message body is itself a denial-of-service vector regardless of
# any single regex's own complexity. These limits are generous for a normal
# chat prompt while keeping worst-case scan time well under a second.
MAX_MESSAGE_LENGTH = 10_000
MAX_MESSAGES = 100


class Message(BaseModel):
    role: str
    content: str = Field(..., max_length=MAX_MESSAGE_LENGTH)


class ChatRequest(BaseModel):
    model: str
    messages: list[Message] = Field(..., min_length=1, max_length=MAX_MESSAGES)


@app.post("/v1/chat/completions")
async def chat_completions(req: ChatRequest, request: Request):
    start = time.perf_counter()
    user = request.headers.get("X-User-Id", "anonymous")
    action = "error"
    http_status = 500
    entity_counts: dict[str, int] = {}
    response_body = None

    try:
        messages = [m.model_dump() for m in req.messages]

        # The detectors are CPU-bound, synchronous regex work. Running them
        # inline on the event loop means one slow/adversarial request blocks
        # every other concurrent request on this single-threaded loop —
        # confirmed: a crafted payload froze the whole server for 5+ minutes
        # for every user, not just the one sending it. Offloading to a
        # worker thread keeps the event loop free to keep serving others.
        upstream_messages, vault, action, findings = await run_in_threadpool(
            build_upstream_messages, messages, POLICY
        )
        entity_counts = dict(Counter(f.type for f in findings))

        upstream = get_upstream()
        reply = await upstream.chat(req.model, upstream_messages)
        reply = restore(reply, vault)

        http_status = 200
        response_body = {
            "id": "chatcmpl-maskly",
            "object": "chat.completion",
            "model": req.model,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": reply},
                    "finish_reason": "stop",
                }
            ],
            # Side-channel field, not part of the OpenAI-compatible shape:
            # lets a caller (e.g. the dashboard) show what Maskly actually did
            # with this request without parsing the reply text.
            "maskly": {"action": action, "entity_counts": entity_counts},
        }
    except BlockedError as exc:
        action = "block"
        http_status = 400
        entity_counts = dict(Counter(f.type for f in exc.findings))
        response_body = JSONResponse(
            status_code=400,
            content={"error": {"type": "blocked", "categories": exc.categories}},
        )
    except Exception:
        action = "error"
        http_status = 500
        response_body = JSONResponse(
            status_code=500, content={"error": {"type": "internal_error"}}
        )
    finally:
        latency_ms = (time.perf_counter() - start) * 1000
        try:
            log_event(
                user=user,
                action=action,
                http_status=http_status,
                entity_counts=entity_counts,
                latency_ms=latency_ms,
            )
        except Exception:
            pass

    return response_body


# The audit log lives in this process's local SQLite file. A dashboard
# running elsewhere (e.g. Streamlit Community Cloud, which can't see this
# container's filesystem) reads it through these endpoints instead of a
# shared DB or direct file access. FastAPI runs sync `def` handlers in a
# worker thread automatically, so these don't block the event loop.
@app.get("/audit/summary")
def audit_summary():
    return get_summary()


@app.get("/audit/events")
def audit_events(limit: int = 50):
    return get_events(limit=limit)
