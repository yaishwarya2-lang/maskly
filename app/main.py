from fastapi import FastAPI
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from app.policy import load_policy
from app.proxy import BlockedError, build_upstream_messages, get_upstream
from app.redactor import restore

app = FastAPI()
POLICY = load_policy()


class Message(BaseModel):
    role: str
    content: str


class ChatRequest(BaseModel):
    model: str
    messages: list[Message]


@app.post("/v1/chat/completions")
async def chat_completions(req: ChatRequest):
    try:
        messages = [m.model_dump() for m in req.messages]
        upstream_messages, vault = build_upstream_messages(messages, POLICY)
    except BlockedError as exc:
        return JSONResponse(
            status_code=400,
            content={"error": {"type": "blocked", "categories": exc.categories}},
        )
    except Exception:
        return JSONResponse(
            status_code=500, content={"error": {"type": "internal_error"}}
        )

    try:
        upstream = get_upstream()
        reply = await upstream.chat(req.model, upstream_messages)
        reply = restore(reply, vault)
    except Exception:
        return JSONResponse(
            status_code=500, content={"error": {"type": "internal_error"}}
        )

    return {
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
    }
