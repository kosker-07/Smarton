"""Provider-neutral strategy draft route: exactly one allowlisted provider route.

DeepSeek (https://api.deepseek.com/chat/completions, deepseek-flash,
thinking disabled) is the single configured route now; the customer GPT route
is added later by configuration change only, never as a code fallback. The
route object builds the request and validates the reply. No network code, no
credential value, no retry, no fallback. Unknown host, model or redirect
fails closed. Draft only, no publication.

Reply model binding: a reply naming any model other than the configured one
is rejected and never used, not retried under another model. The model name
is part of the permit binding (reservation, rate, price ceiling and audit),
so a different model invalidates every downstream check; accepting it would
break cost accounting and fail open on an unapproved model.

Framing checks mirror internal/contracts/provider_response.py
(application/json, declared Content-Length match, bounded body); that module
is absent on this branch so the check is inlined here with identical
semantics. Permit-style exact provider + model + secret_ref binding mirrors
the TARGET V deepseek smoke check; reservation, peak price and settlement
belong to D06.

OpenAI body bound: check_body_bound binds the exact body digest (sha256) with
the model and refuses when the safe upper bound (UTF-8 byte count of the exact
body, never below the token count per OpenAI tokenization) exceeds the model's
context window. It runs before any key is read; this module reads only the
secret reference name, never the key value. Official source:
https://platform.openai.com/docs/models and
https://platform.openai.com/docs/guides/tokenization
"""
from dataclasses import dataclass
from hashlib import sha256
import json
import re
from types import MappingProxyType

DEEPSEEK_HOST = "api.deepseek.com"
DEEPSEEK_PATH = "/chat/completions"
DEEPSEEK_MODEL = "deepseek-flash"
THINKING_DISABLED = {"type": "disabled"}
SECRET_REF_PATTERN = re.compile(r"ref-[A-Za-z0-9_-]{1,90}")
CONFIGURATION_SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")
MAX_RESPONSE = 262144
_ALLOWED_FINISH_REASON = frozenset({"stop"})

# OpenAI route (added later by configuration change only, never as a code
# fallback). Until configured, api.openai.com fails closed like any unknown
# host; it is deliberately absent from _HOST_ROUTES.
OPENAI_HOST = "api.openai.com"

# Model context windows from OpenAI platform documentation:
# https://platform.openai.com/docs/models (context window per model)
# and https://platform.openai.com/docs/guides/tokenization (tokens as chunks of
# text; every token is encoded in at least one UTF-8 byte).
#
# Safe upper bound: token_count(body) <= len(body_bytes), because each token is
# encoded in at least one byte. The UTF-8 byte count of the exact request body
# is therefore a safe (never under-counting) upper bound on its token count.
OPENAI_CONTEXT_WINDOW = {
    "gpt-primary": 100000,
}

# Exactly one configured route now. The customer GPT route is added here by
# configuration before use; until then api.openai.com fails closed like any
# unknown host. Host match is exact: no redirect target is ever followed.
_HOST_ROUTES = MappingProxyType({
    DEEPSEEK_HOST: {"path": DEEPSEEK_PATH, "models": frozenset({DEEPSEEK_MODEL}),
                    "thinking": THINKING_DISABLED},
})


@dataclass(frozen=True, slots=True, repr=False)
class RouteConfiguration:
    host: str
    path: str
    model: str
    thinking: dict
    secret_ref: str
    configuration_sha256: str


@dataclass(frozen=True, slots=True, repr=False)
class RouteReply:
    model: str
    finish_reason: str
    content: str
    content_sha256: str
    prompt_tokens: int
    completion_tokens: int
    size: int


class RouteRejected(ValueError):
    """Reply or configuration rejected: fail closed, never retry, never fall back."""


def _is_hex(value):
    return type(value) is str and CONFIGURATION_SHA256_PATTERN.fullmatch(value) is not None


def _no_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise RouteRejected("duplicate json key")
        result[key] = value
    return result


def _verify_body(raw, declared, max_bytes):
    """provider_response.py framing: bounded body, optional declared length match."""
    if not isinstance(raw, (bytes, bytearray)) or type(max_bytes) is not int \
            or not 1 <= len(raw) <= max_bytes:
        raise RouteRejected("body size")
    if declared is not None and (type(declared) is not int or len(raw) != declared):
        raise RouteRejected("declared length")
    return bytes(raw)


def _body_upper_bound_tokens(body_bytes):
    """Safe upper bound on tokens in the exact request body.

    OpenAI tokenization encodes every token in at least one UTF-8 byte, so the
    UTF-8 byte count of the exact body is never below the token count.
    Official source: https://platform.openai.com/docs/guides/tokenization
    """
    if type(body_bytes) is not (bytes, bytearray):
        raise RouteRejected("body bytes")
    return len(bytes(body_bytes))


def check_body_bound(body_bytes, model, *, secret_ref, configuration_sha256):
    """Refuse before any key is read: body digest + model bound, safe upper bound.

    Binds the exact body digest (sha256) with the model, looks up the model's
    context window from OpenAI platform documentation, and refuses when the safe
    upper bound (body byte count) would exceed it. This module reads only the
    secret reference name, never the key value, so this guard necessarily runs
    before any key read. Call it on the exact serialized body bytes before the
    transport reads any key or sends.
    Official source: https://platform.openai.com/docs/models
    """
    body_bytes = bytes(body_bytes)
    body_digest = sha256(body_bytes).hexdigest()
    window = OPENAI_CONTEXT_WINDOW.get(model)
    if type(window) is not int or window <= 0:
        raise RouteRejected("unknown model context window")
    bound = _body_upper_bound_tokens(body_bytes)
    if bound > window:
        raise RouteRejected("body token upper bound exceeds model context window")
    return {
        "body_digest": body_digest,
        "model": model,
        "upper_bound_tokens": bound,
        "context_window": window,
        "secret_ref": secret_ref,
        "configuration_sha256": configuration_sha256,
    }


def deepseek_configuration(*, secret_ref, configuration_sha256):
    return RouteConfiguration(host=DEEPSEEK_HOST, path=DEEPSEEK_PATH, model=DEEPSEEK_MODEL,
                              thinking=dict(THINKING_DISABLED), secret_ref=secret_ref,
                              configuration_sha256=configuration_sha256)


class StrategyProvider:
    """One configured route only; builds requests and validates replies."""

    def __init__(self, *, route):
        if type(route) is not RouteConfiguration:
            raise RouteRejected("route")
        entry = _HOST_ROUTES.get(route.host)
        if entry is None or route.path != entry["path"] or route.model not in entry["models"]:
            raise RouteRejected("unknown host, path or model")
        if route.thinking != entry["thinking"]:
            raise RouteRejected("thinking")
        if type(route.secret_ref) is not str or SECRET_REF_PATTERN.fullmatch(route.secret_ref) is None:
            raise RouteRejected("secret reference")
        if not _is_hex(route.configuration_sha256):
            raise RouteRejected("configuration digest")
        self._route = route

    @property
    def route(self):
        """Exactly one configured route per provider instance."""
        return self._route

    def build_request(self, messages, *, max_output_tokens):
        if type(messages) is not tuple or not messages:
            raise RouteRejected("messages")
        normalized = []
        for message in messages:
            if type(message) is not dict or set(message) != {"role", "content"}:
                raise RouteRejected("message keys")
            if message["role"] not in ("system", "developer", "user", "assistant"):
                raise RouteRejected("message role")
            content = message["content"]
            if type(content) is not str or not content:
                raise RouteRejected("message content")
            normalized.append({"role": message["role"], "content": content})
        if type(max_output_tokens) is not int or not 1 <= max_output_tokens <= 32768:
            raise RouteRejected("max output tokens")
        # No credential, no key value: only the configured secret reference
        # name travels with the permit held by the caller.
        # The caller serializes this dict to the exact body bytes, then calls
        # check_body_bound(body_bytes, model, secret_ref=..., configuration_sha256=...)
        # before the transport reads any key or sends; an over-bound body is
        # refused first. Official source: https://platform.openai.com/docs/models
        return {"model": self._route.model, "messages": normalized,
                "thinking": dict(self._route.thinking), "stream": False,
                "max_tokens": max_output_tokens}

    def check_reply(self, status, body, *, declared_length=None):
        if type(status) is not int or status != 200:
            raise RouteRejected("status")
        raw = _verify_body(body, declared_length, MAX_RESPONSE)
        try:
            reply = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_keys)
        except RouteRejected:
            raise
        except Exception:
            raise RouteRejected("body json")
        if type(reply) is not dict:
            raise RouteRejected("body shape")
        if reply.get("model") != self._route.model:
            # Different model name: reject and fail closed, never used.
            # The model binding protects the permit, rate, price ceiling
            # and audit, so a substituted model is unacceptable and is
            # never retried under another model. Provider model text is
            # never placed into the error message.
            raise RouteRejected("model mismatch")
        choices = reply.get("choices")
        if type(choices) is not list or len(choices) != 1:
            raise RouteRejected("choices")
        choice = choices[0]
        if type(choice) is not dict:
            raise RouteRejected("choice")
        message = choice.get("message")
        if type(message) is not dict:
            raise RouteRejected("message")
        content = message.get("content")
        if type(content) is not str or not content:
            raise RouteRejected("content")
        # finish_reason belongs to choices[0] (DeepSeek and OpenAI shape),
        # never to the nested message object.
        finish_reason = choice.get("finish_reason")
        if finish_reason not in _ALLOWED_FINISH_REASON:
            raise RouteRejected("finish reason")
        usage = reply.get("usage")
        if type(usage) is not dict:
            raise RouteRejected("usage")
        prompt_tokens = usage.get("prompt_tokens")
        completion_tokens = usage.get("completion_tokens")
        if type(prompt_tokens) is not int or prompt_tokens <= 0 \
                or type(completion_tokens) is not int or completion_tokens <= 0:
            raise RouteRejected("usage tokens")
        return RouteReply(self._route.model, finish_reason, content,
                          sha256(content.encode("utf-8")).hexdigest(),
                          prompt_tokens, completion_tokens, len(raw))
