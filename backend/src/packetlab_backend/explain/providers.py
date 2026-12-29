"""One small adapter per LLM API. Each takes a prompt and returns the JSON text of the answer."""

import json
from collections.abc import Callable
from typing import Any, Literal, Protocol

import anthropic
import httpx2

MAX_REPLY_BYTES = 1_000_000
MAX_TOKENS = 16_000

type ProviderName = Literal["anthropic", "openai", "gemini"]


class ProviderError(Exception):
    """The provider gave no usable answer. Holds a short category and never a response body."""


class Provider(Protocol):
    name: ProviderName
    model: str

    def complete(self, system: str, user: str, schema: dict[str, Any]) -> str: ...


class Anthropic:
    name: ProviderName = "anthropic"

    def __init__(self, model: str, key: str, base_url: str | None, timeout: float) -> None:
        self.model = model
        self._client = anthropic.Anthropic(
            api_key=key, base_url=base_url, timeout=timeout, max_retries=1
        )

    def complete(self, system: str, user: str, schema: dict[str, Any]) -> str:
        try:
            reply = self._client.messages.create(
                model=self.model,
                max_tokens=MAX_TOKENS,
                system=system,
                messages=[{"role": "user", "content": user}],
                output_config={
                    "effort": "medium",
                    "format": {"type": "json_schema", "schema": schema},
                },
            )
            # Other stops: refusal, max_tokens, schema_enforcement_failed.
            if reply.stop_reason != "end_turn":
                raise ProviderError(f"stopped: {reply.stop_reason}")
            return "".join(block.text for block in reply.content if block.type == "text")
        except anthropic.APITimeoutError:
            raise ProviderError("timeout") from None
        except anthropic.APIStatusError as exc:
            raise ProviderError(f"http {exc.status_code}") from None
        except anthropic.APIError:
            raise ProviderError("connection") from None
        except ValueError, TypeError, AttributeError:  # the SDK does not check the body's shape
            raise ProviderError("malformed reply") from None


def _post(url: str, headers: dict[str, str], body: dict[str, Any], timeout: float) -> Any:
    """Send JSON and read JSON. Bounded in size, and redirects are not followed."""
    received = bytearray()
    try:
        with httpx2.stream("POST", url, headers=headers, json=body, timeout=timeout) as response:
            if response.status_code != 200:
                raise ProviderError(f"http {response.status_code}")
            for chunk in response.iter_bytes():
                received += chunk
                if len(received) > MAX_REPLY_BYTES:
                    raise ProviderError("reply too large")
        return json.loads(received)
    except httpx2.TimeoutException:
        raise ProviderError("timeout") from None
    except httpx2.HTTPError:
        raise ProviderError("connection") from None
    except ValueError:
        raise ProviderError("malformed reply") from None


class OpenAICompatible:
    """The chat completions API, as OpenAI and many local servers offer it."""

    name: ProviderName = "openai"

    def __init__(self, model: str, key: str, base_url: str | None, timeout: float) -> None:
        self.model = model
        self._url = (base_url or "https://api.openai.com/v1").rstrip("/") + "/chat/completions"
        self._headers = {"Authorization": f"Bearer {key}"} if key else {}
        self._timeout = timeout

    def complete(self, system: str, user: str, schema: dict[str, Any]) -> str:
        body = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "response_format": {
                "type": "json_schema",
                "json_schema": {"name": "explanation", "strict": True, "schema": schema},
            },
        }
        reply = _post(self._url, self._headers, body, self._timeout)
        try:
            choice = reply["choices"][0]
            text = choice["message"]["content"]
            finished = choice["finish_reason"] == "stop"
        except KeyError, IndexError, TypeError:
            raise ProviderError("malformed reply") from None
        if not finished or not isinstance(text, str):
            raise ProviderError("stopped early")
        return text


class Gemini:
    """The generateContent API. It keeps no state, unlike the newer Interactions API."""

    name: ProviderName = "gemini"

    def __init__(self, model: str, key: str, base_url: str | None, timeout: float) -> None:
        self.model = model
        base = (base_url or "https://generativelanguage.googleapis.com/v1beta").rstrip("/")
        self._url = f"{base}/models/{model}:generateContent"
        self._headers = {"x-goog-api-key": key}
        self._timeout = timeout

    def complete(self, system: str, user: str, schema: dict[str, Any]) -> str:
        body = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": user}]}],
            "generationConfig": {
                "responseMimeType": "application/json",
                "responseJsonSchema": schema,
                "maxOutputTokens": MAX_TOKENS,
            },
        }
        reply = _post(self._url, self._headers, body, self._timeout)
        try:
            candidate = reply["candidates"][0]
            if candidate["finishReason"] != "STOP":
                raise ProviderError("stopped early")
            parts = candidate["content"]["parts"]
            return "".join(part["text"] for part in parts if not part.get("thought"))
        except KeyError, IndexError, TypeError, AttributeError:
            raise ProviderError("malformed reply") from None


PROVIDERS: dict[ProviderName, Callable[[str, str, str | None, float], Provider]] = {
    "anthropic": Anthropic,
    "openai": OpenAICompatible,
    "gemini": Gemini,
}
