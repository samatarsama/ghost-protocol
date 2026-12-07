"""Chat endpoint: wraps the LLM client as a security-recon assistant."""
from __future__ import annotations

import json
import os
import time
from typing import AsyncIterator, List, Literal, Optional

from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from llm import LLMUnavailable, ask_llm

router = APIRouter(prefix="/api/chat", tags=["chat"])

import os as _os
_PROJ = _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
HISTORY_PATH = _os.environ.get("RECON_CHAT_HISTORY") or _os.path.join(_PROJ, "reports", "chat_history.json")

SYSTEM_PROMPT = (
    "You are the assistant for a security-reconnaissance suite used for AUTHORIZED "
    "testing only. You help the operator plan and interpret recon work against targets "
    "that are already inside a defined authorization scope. The suite can perform:\n"
    "  - subdomain enumeration (via the 'subdork' module)\n"
    "  - Shodan host lookups\n"
    "  - port scanning\n"
    "  - vulnerability scanning: SQL injection, XSS, and prompt-injection probes\n"
    "  - fuzzing of endpoints and parameters\n"
    "  - findings/report marking\n"
    "You may SUGGEST concrete commands or steps, but you do NOT execute anything yourself; "
    "execution happens through the suite's other API endpoints, which enforce the scope. "
    "Always remind the operator that every target must be within the authorized scope, and "
    "refuse to help target anything that is out of scope or clearly unauthorized."
)


class Message(BaseModel):
    role: Literal["user", "assistant", "system"]
    content: str


class ChatBody(BaseModel):
    """Accepts BOTH shapes:

      - backend-native: ``{messages:[{role,content}], stream}``
      - frontend:       ``{message, context:[{role,content}], stream}``

    The frontend shape is normalized to ``messages`` internally: each context
    chip is turned into a prefixed system message, then the user ``message``
    is appended as the final user turn.
    """

    messages: Optional[List[Message]] = None
    message: Optional[str] = None
    context: Optional[List[Message]] = None
    stream: bool = False

    def normalized_messages(self) -> List[Message]:
        if self.messages:
            return list(self.messages)
        out: List[Message] = []
        for chip in self.context or []:
            # Context-chip content passes through as a prefixed system message.
            out.append(Message(role="system", content=f"[context]\n{chip.content}"))
        if self.message:
            out.append(Message(role="user", content=self.message))
        return out


def _load_history() -> list:
    if not os.path.exists(HISTORY_PATH):
        return []
    try:
        with open(HISTORY_PATH, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def _save_history(history: list) -> None:
    os.makedirs(os.path.dirname(HISTORY_PATH), exist_ok=True)
    try:
        with open(HISTORY_PATH, "w", encoding="utf-8") as fh:
            json.dump(history[-500:], fh, indent=2)
    except OSError:
        pass


def _append_history(role: str, content: str) -> None:
    history = _load_history()
    history.append({"role": role, "content": content, "ts": time.time()})
    _save_history(history)


def _stitch(messages: List[Message]) -> tuple[str, str]:
    """Combine messages into a single system prompt and user turn."""
    system_parts = [SYSTEM_PROMPT]
    convo_parts: List[str] = []
    for m in messages:
        if m.role == "system":
            system_parts.append(m.content)
        elif m.role == "user":
            convo_parts.append(f"User: {m.content}")
        elif m.role == "assistant":
            convo_parts.append(f"Assistant: {m.content}")
    system = "\n\n".join(system_parts)
    user = "\n".join(convo_parts) if convo_parts else ""
    return system, user


@router.post("")
async def chat(body: ChatBody):
    messages = body.normalized_messages()
    if not messages:
        raise HTTPException(status_code=400, detail="provide either 'messages' or 'message'")

    system, user = _stitch(messages)
    last_user = next((m.content for m in reversed(messages) if m.role == "user"), "")

    if body.stream:
        async def event_stream() -> AsyncIterator[bytes]:
            collected: List[str] = []
            try:
                stream_iter = await ask_llm(system, user, stream=True)
                async for chunk in stream_iter:  # type: ignore[union-attr]
                    collected.append(chunk)
                    yield f"data: {json.dumps({'delta': chunk})}\n\n".encode("utf-8")
            except LLMUnavailable as exc:
                yield f"data: {json.dumps({'error': str(exc)})}\n\n".encode("utf-8")
            else:
                if last_user:
                    _append_history("user", last_user)
                _append_history("assistant", "".join(collected))
            yield b"data: [DONE]\n\n"

        return StreamingResponse(event_stream(), media_type="text/event-stream")

    try:
        reply = await ask_llm(system, user, stream=False)
    except LLMUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc))

    if last_user:
        _append_history("user", last_user)
    _append_history("assistant", reply)
    return {"content": reply, "reply": reply}


@router.get("/history")
def history() -> dict:
    return {"messages": _load_history()[-50:]}
