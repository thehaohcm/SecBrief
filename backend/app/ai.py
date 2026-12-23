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


def _message_text(msg) -> str:
    """Text of one choice message. Some models/gateways (reasoning models, local servers) leave `content` empty and
    put the answer in `reasoning_content`/`reasoning`, or return content as a list of parts."""
    for field in ("content", "reasoning_content", "reasoning"):
        v = getattr(msg, field, None)
        if isinstance(v, str) and v.strip():
            return v
        if isinstance(v, list):  # content parts
            parts = [p.get("text") if isinstance(p, dict) else getattr(p, "text", None) for p in v]
            joined = "".join(x for x in parts if isinstance(x, str))
            if joined.strip():
                return joined
    return ""


def _gateway_error(resp) -> str:
    """Some gateways (combo routers, one upstream model down) answer HTTP 200 with `choices: []` and a top-level
    `error` object. That message is the real reason, not an empty model reply: surface it in the AIError."""
    if resp is None:
        return ""
    err = getattr(resp, "error", None)
    if err is None:
        err = (getattr(resp, "model_extra", None) or {}).get("error")
    if isinstance(err, dict):
        err = err.get("message") or err.get("error") or err
    return " ".join(str(err).split())[:400] if err else ""


def _complete(messages: list[dict], model: str | None = None, temperature: float = 0.2) -> str:
    global _json_mode
    model = model or settings.ai_model_id
    if not settings.ai_api_key or not model:
        raise AIError("AI_API_KEY / AI_MODEL_ID not set in .env")
    client = OpenAI(base_url=settings.ai_base_url, api_key=settings.ai_api_key, timeout=180, max_retries=1)
    kw = dict(model=model, messages=messages, temperature=temperature)

    def ask(json_mode: bool):
        try:
            extra = {"response_format": {"type": "json_object"}} if json_mode else {}
            return client.chat.completions.create(**kw, **extra)
        except BadRequestError as e:  # gateway/model rejected json_object: retry without it (see caller)
            if not json_mode:
                raise AIError(f"AI request failed: {e}") from e
            return None
        except OpenAIError as e:
            raise AIError(f"AI request failed: {e}") from e

    resp = None
    # 2nd attempt drops response_format: some gateways/models answer an EMPTY content when json_object is forced
    for json_mode in ([True, False] if _json_mode else [False, False]):
        resp = ask(json_mode)
        if resp is None:  # BadRequestError on json_object: remember it and ask again without it
            _json_mode = False
            json_mode, resp = False, ask(False)
        content = _message_text(resp.choices[0].message) if resp and resp.choices else ""
        if content.strip():
            if _json_mode and not json_mode:
                _json_mode = False  # json_object produced an empty reply earlier: stop using it
            return content
    finish = resp.choices[0].finish_reason if resp and resp.choices else "no choices"
    why = _gateway_error(resp)
    raise AIError(f"AI returned an empty reply (model={model}, finish_reason={finish}, base_url={settings.ai_base_url})"
                  + (f": gateway error: {why}" if why else ""))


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
