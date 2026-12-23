import json
import re

from openai import BadRequestError, OpenAI, OpenAIError
from pydantic import ValidationError

from .config import settings
from .schemas import AIResponse


class AIError(Exception):
    pass


_json_mode = True  # flips to False once the gateway has rejected response_format and the fallback worked


def _extract_json(text: str) -> dict:
    fence = re.search(r"```(?:json)?\s*(.*?)```", text, re.S)
    if fence:
        text = fence.group(1)
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        raise ValueError("no JSON object found in reply")
    return json.loads(text[start : end + 1])


def _complete(messages: list[dict], model: str | None = None, temperature: float = 0.2) -> str:
    global _json_mode
    model = model or settings.ai_model_id
    if not settings.ai_api_key or not model:
        raise AIError("AI_API_KEY / AI_MODEL_ID not set in .env")
    client = OpenAI(base_url=settings.ai_base_url, api_key=settings.ai_api_key, timeout=180, max_retries=1)
    kw = dict(model=model, messages=messages, temperature=temperature)
    try:
        try:
            if _json_mode:
                resp = client.chat.completions.create(**kw, response_format={"type": "json_object"})
            else:
                resp = client.chat.completions.create(**kw)
        except BadRequestError:
            if not _json_mode:
                raise
            resp = client.chat.completions.create(**kw)  # gateway/model rejected json_object: parse from text
            _json_mode = False
    except OpenAIError as e:
        raise AIError(f"AI request failed: {e}") from e
    content = resp.choices[0].message.content if resp.choices else None
    if not content:
        raise AIError("AI returned an empty reply")
    return content


def call_json(messages: list[dict], build, model: str | None = None, temperature: float = 0.2) -> tuple[object, str]:
    """Generic structured call: `build(parsed_json)` validates/converts and raises ValueError to reject the reply.
    One corrective retry feeds the rejection reason back to the model. Used by the live mode."""
    msgs = list(messages)
    for attempt in (1, 2):
        raw = _complete(msgs, model, temperature)
        try:
            return build(_extract_json(raw)), raw
        except (ValueError, ValidationError) as e:
            err = str(e)[:600]
            if attempt == 2:
                raise AIError(f"AI output rejected: {err}") from e
            msgs += [
                {"role": "assistant", "content": raw},
                {"role": "user", "content": f"Your reply was rejected: {err}\nReply with ONLY the corrected JSON object."},
            ]
    raise AssertionError("unreachable")


def call(messages: list[dict], model: str | None = None, temperature: float = 0.2) -> tuple[AIResponse, str]:
    """Return (validated response, raw text). One automatic retry on malformed/invalid JSON."""
    msgs = list(messages)
    for attempt in (1, 2):
        raw = _complete(msgs, model, temperature)
        try:
            return AIResponse.model_validate(_extract_json(raw)), raw
        except (ValueError, ValidationError) as e:  # JSONDecodeError and pydantic ValidationError are ValueErrors
            err = str(e)[:500]
            if attempt == 2:
                raise AIError(f"AI returned invalid JSON: {err}") from e
            msgs += [
                {"role": "assistant", "content": raw},
                {"role": "user", "content": f"Your reply was invalid: {err}\nReply with ONLY the corrected JSON object."},
            ]
    raise AssertionError("unreachable")
