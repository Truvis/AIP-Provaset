"""The anthropic backend: Claude through the official Python SDK.

One tool-less request per call. The output is held to a JSON Schema through
output_config.format. The stop reason is checked before any content is read.
"""

from __future__ import annotations

import json
from typing import Any

import anthropic

from ..config import REFUSAL_FALLBACK_BETA
from . import (
    STATUS_ERROR,
    STATUS_INVALID_OUTPUT,
    STATUS_MAX_TOKENS,
    STATUS_OK,
    STATUS_REFUSAL,
    STATUS_SCHEMA_FAILED,
    ModelFatalError,
    ModelRequest,
    ModelResult,
)

SIGN_IN_HINT = (
    "Sign in with: ant auth login   # or set ANTHROPIC_API_KEY, "
    "ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart"
)
RETENTION_HINT = (
    "If the request itself looks valid, check the account's data retention setting: "
    "Claude Opus 5.6 requires 30-day data retention. PROVAFORGE_MODEL selects another model."
)


class AnthropicBackend:
    name = "anthropic"

    def __init__(self, client: Any = None, *, refusal_fallback: bool = True) -> None:
        # The zero-argument client takes credentials from the environment:
        # ANTHROPIC_API_KEY, ANTHROPIC_AUTH_TOKEN or an "ant auth login" profile.
        # A profile that is named but missing or damaged fails here already.
        try:
            self._client = client if client is not None else anthropic.Anthropic()
        except anthropic.CredentialsError as exc:
            raise ModelFatalError(f"the stored credentials could not be loaded: {exc}. {SIGN_IN_HINT}") from exc
        self._refusal_fallback = refusal_fallback

    # -- request -------------------------------------------------------------

    def _params(self, request: ModelRequest) -> dict[str, Any]:
        system = [{"type": "text", "text": text} for text in request.system]
        # Two cache breakpoints. The first is on the last stable block: the
        # task and the catalogue are the same for every CVE. The second is on
        # the evidence, because the second draft of a CVE sends the same
        # request again right after the first one and then reads all of it
        # from the cache. Writing costs 1.25 times the input price and
        # reading a small fraction of it.
        system[-1]["cache_control"] = {"type": "ephemeral"}
        evidence = {"type": "text", "text": request.user, "cache_control": {"type": "ephemeral"}}
        return {
            "model": request.model,
            "max_tokens": request.max_tokens,
            "system": system,
            "messages": [{"role": "user", "content": [evidence]}],
            "thinking": {"type": "adaptive"},
            "output_config": {
                "effort": request.effort,
                "format": {"type": "json_schema", "schema": anthropic.transform_schema(request.schema)},
            },
        }

    def _send(self, request: ModelRequest) -> Any:
        params = self._params(request)
        if self._refusal_fallback:
            # Server-side refusal fallback: when the requested model declines
            # for policy reasons, the API re-runs the request on its default
            # fallback model inside the same call.
            return self._client.beta.messages.create(betas=[REFUSAL_FALLBACK_BETA], fallbacks="default", **params)
        return self._client.messages.create(**params)

    # -- response ------------------------------------------------------------

    def _read(self, message: Any, request: ModelRequest) -> ModelResult:
        usage = getattr(message, "usage", None)
        counts = {}
        for name in ("input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"):
            value = getattr(usage, name, None)
            if isinstance(value, int):
                counts[name] = value
        iterations = getattr(usage, "iterations", None) or []
        result = ModelResult(
            status=STATUS_ERROR,
            model=str(getattr(message, "model", "") or request.model),
            backend=self.name,
            stop_reason=str(getattr(message, "stop_reason", "") or ""),
            fallback_used=any(getattr(entry, "type", "") == "fallback_message" for entry in iterations),
            request_id=str(getattr(message, "_request_id", "") or ""),
            usage=counts,
        )

        # The stop reason decides whether the content may be read at all.
        stop = result.stop_reason
        if stop == "refusal":
            details = getattr(message, "stop_details", None)
            category = getattr(details, "category", None)
            result.status = STATUS_REFUSAL
            result.detail = f"the model declined the request (category: {category or 'not given'})"
            return result
        if stop == "max_tokens":
            result.status = STATUS_MAX_TOKENS
            result.detail = "output was cut off at max_tokens; raise PROVAFORGE_MAX_TOKENS or lower PROVAFORGE_EFFORT"
            return result
        if stop == "schema_enforcement_failed":
            result.status = STATUS_SCHEMA_FAILED
            result.detail = "the output never matched the schema; the response was discarded"
            return result
        if stop != "end_turn":
            result.detail = f"unexpected stop_reason {stop!r}"
            return result

        text = None
        for block in reversed(getattr(message, "content", None) or []):
            if getattr(block, "type", "") == "text":
                text = getattr(block, "text", None)
                break
        if not isinstance(text, str) or not text.strip():
            result.status = STATUS_INVALID_OUTPUT
            result.detail = "the response has no text block"
            return result
        try:
            output = json.loads(text)
        except ValueError as exc:
            result.status = STATUS_INVALID_OUTPUT
            result.detail = f"the response text is not JSON: {exc}"
            return result
        if not isinstance(output, dict):
            result.status = STATUS_INVALID_OUTPUT
            result.detail = "the response JSON is not an object"
            return result
        result.status = STATUS_OK
        result.output = output
        return result

    def _attempt(self, request: ModelRequest) -> ModelResult:
        # The SDK retries rate limits, overloads and connection errors
        # itself. An exception that arrives here is one it gave up on or one
        # that a retry cannot fix, so there is no retry loop in this module.
        # The clauses run from the most specific class to the base class. A
        # failure that every further request would repeat stops the batch.
        try:
            message = self._send(request)
        except anthropic.BadRequestError as exc:
            raise ModelFatalError(f"the API rejected the request (400): {exc.message}. {RETENTION_HINT}") from exc
        except anthropic.AuthenticationError as exc:
            raise ModelFatalError(f"authentication failed (401). {SIGN_IN_HINT}") from exc
        except anthropic.PaymentRequiredError as exc:
            raise ModelFatalError(f"the account has a billing problem (402): {exc.message}") from exc
        except anthropic.PermissionDeniedError as exc:
            raise ModelFatalError(f"the credential may not make this request (403): {exc.message}") from exc
        except anthropic.NotFoundError as exc:
            raise ModelFatalError(
                f"model {request.model!r} was not found or is not available to this account (404)"
            ) from exc
        except anthropic.EnforcedSpendLimitReachedError as exc:
            # A 429 as well, but not a rate limit: every request fails until
            # the cap is raised or the month ends.
            raise ModelFatalError(f"the account reached its monthly spend limit (429, {exc.error_code})") from exc
        except anthropic.RateLimitError as exc:
            return self._failed(request, f"rate limited after the SDK's retries (429, {exc.type or 'rate_limit_error'})")
        except anthropic.APIStatusError as exc:
            kind = "server error" if exc.status_code >= 500 else "API error"
            return self._failed(request, f"{kind} ({exc.status_code}, {exc.type or 'no type'})")
        except anthropic.APITimeoutError:
            return self._failed(request, "the request timed out after the SDK's retries")
        except anthropic.APIConnectionError:
            return self._failed(request, "could not reach the API after the SDK's retries")
        except anthropic.APIError as exc:
            # No status and no connection failure: the body was not the shape the SDK expects.
            return self._failed(request, f"unreadable API response ({type(exc).__name__})")
        except anthropic.CredentialsError as exc:
            raise ModelFatalError(f"the stored credentials could not be loaded: {exc}. {SIGN_IN_HINT}") from exc
        except (TypeError, ValueError) as exc:
            # The SDK raises these before sending: no credential could be
            # resolved, or a parameter cannot be sent as given.
            raise ModelFatalError(f"the SDK could not send the request: {exc}. {SIGN_IN_HINT}") from exc
        return self._read(message, request)

    def _failed(self, request: ModelRequest, detail: str) -> ModelResult:
        return ModelResult(status=STATUS_ERROR, model=request.model, backend=self.name, detail=detail)

    def complete(self, request: ModelRequest) -> ModelResult:
        result = self._attempt(request)
        if result.status != STATUS_SCHEMA_FAILED:
            return result
        # Not an API error: a 200 whose output never matched the schema, which
        # the SDK does not retry. The API documentation says to discard it and
        # that sending the request again can succeed, so it is sent once more.
        # A second failure is recorded.
        second = self._attempt(request)
        second.attempts = 2
        if second.status == STATUS_SCHEMA_FAILED:
            second.detail = "the output did not match the schema on two attempts; check that prompt and schema agree"
        return second
