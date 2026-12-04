"""One provider request at a time. Never forward credentials across redirects."""
import json
import math
import time
import urllib.error
import urllib.request

from . import PRESETS, anthropic, api_key, openai_compat, settings
from ..common import OpError


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


RATE_LIMIT_STATUS = (429, 503, 529)             # too many requests, unavailable, overloaded


def provider_error(message, status=None):
    """OpError(provider_error) that remembers the HTTP status, so the chat can tell a rate limit from other errors."""
    err = OpError(message, "provider_error")
    err.http_status = status
    return err


def rate_limited(exc) -> bool:
    return getattr(exc, "http_status", None) in RATE_LIMIT_STATUS


def number(value):
    try:
        n = float(value)
        return n if math.isfinite(n) and n >= 0 else None
    except (TypeError, ValueError, OverflowError):
        return None


class Provider:
    def __init__(self, config, key=""):
        self.config = settings(config["provider"], config.get("base_url", ""), config.get("model", ""))
        self.name = self.config["provider"]
        self.key = api_key(self.config, key)
        self.wire = anthropic if self.name == "anthropic" else openai_compat
        self.opener = urllib.request.build_opener(_NoRedirect())

    def request(self, path, payload=None):
        headers = {"Content-Type": "application/json", **PRESETS[self.name].get("headers", {})}
        if self.key:
            if self.name == "anthropic":
                headers["x-api-key"] = self.key
            else:
                headers["Authorization"] = "Bearer " + self.key
        data = json.dumps(payload, allow_nan=False).encode() if payload is not None else None
        req = urllib.request.Request(self.config["base_url"] + path, data=data, headers=headers)  # noqa: S310
        for attempt in range(3):
            try:
                return self.opener.open(req, timeout=60)
            except urllib.error.HTTPError as exc:
                exc.close()
                if (exc.code != 429 and not 500 <= exc.code < 600) or attempt == 2:
                    raise provider_error(f"{self.name} returned HTTP {exc.code}.", exc.code) from None
                time.sleep(0.5 * 2 ** attempt)
            except OSError:
                raise OpError(f"Could not reach {self.name}. Check the endpoint.", "provider_error") from None

    def models(self, test_key=False):
        try:
            if test_key and self.name == "openrouter" and self.key:
                with self.request("/key"):
                    pass  # /models itself is public
            with self.request("/models") as response:
                rows = json.load(response)["data"]
            models = []
            for row in rows:
                supported = row.get("supported_parameters")
                if (self.name == "openrouter" or supported is not None) and "tools" not in (supported or []):
                    continue
                if row.get("capabilities", {}).get("function_calling") is False:
                    continue
                model = {"id": row["id"], "context": row.get("context_length") or row.get("max_context_length")}
                for field in ("prompt", "completion"):
                    price = number((row.get("pricing") or {}).get(field))
                    if price is not None:
                        model[field] = price * 1_000_000
                models.append(model)
            return models
        except (ValueError, TypeError, KeyError, AttributeError):
            raise OpError("Provider returned an unreadable model list. Enter a model ID.", "provider_error") from None

    def reply(self, system, history, specs, on_text=None):
        if PRESETS[self.name].get("env") and self.name != "other" and not self.key:
            raise OpError(f"Set {PRESETS[self.name]['env']} or save a key in Settings.", "missing_key")
        streaming = on_text is not None
        emit = on_text or (lambda text: None)
        body = self.wire.payload(self.config["model"], system, history, specs, streaming)
        if self.name in {"other", "mistral"}:
            body.pop("stream_options", None)
        if self.name == "anthropic":
            try:
                import anthropic as sdk
            except ImportError:
                pass
            else:
                try:
                    with sdk.Anthropic(api_key=self.key, base_url=self.config["base_url"].removesuffix("/v1"),
                                       http_client=sdk.DefaultHttpxClient(follow_redirects=False),
                                       max_retries=2, timeout=60) as client:
                        result = client.messages.create(**body)
                        events = result if streaming else [result]
                        return self.wire.decode((e.model_dump() for e in events), streaming, emit)
                except Exception as exc:
                    raise provider_error("Anthropic Messages request failed.",
                                         getattr(exc, "status_code", None)) from None
        path = "/messages" if self.name == "anthropic" else "/chat/completions"
        try:
            with self.request(path, body) as response:
                streamed = response.headers.get_content_type() == "text/event-stream"
                events = openai_compat.sse(response) if streamed else [json.load(response)]
                return self.wire.decode(events, streamed, emit)
        except (ValueError, KeyError, TypeError, AttributeError, OSError):
            raise OpError("Provider returned an incomplete or unreadable reply.", "provider_error") from None
