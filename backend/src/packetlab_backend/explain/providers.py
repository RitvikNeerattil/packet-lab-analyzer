"""One small adapter per LLM API. Each takes a prompt and returns the JSON text of the answer."""

import asyncio
import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any, Literal, Protocol

import anthropic
import httpx2

MAX_REPLY_BYTES = 1_000_000
MAX_TOKENS = 16_000
STOPS = frozenset(("refusal", "max_tokens", "schema_enforcement_failed"))

# At INFO and below these write URLs, status lines and bodies, all of which a provider controls.
for library in ("anthropic", "httpx2", "httpcore2"):
    logging.getLogger(library).setLevel(logging.WARNING)

type ProviderName = Literal["anthropic", "openai", "gemini"]


class ProviderError(Exception):
    """The provider gave no usable answer. Holds a short category and never a response body."""


class Provider(Protocol):
    name: ProviderName
    model: str

    def complete(self, system: str, user: str, schema: dict[str, Any]) -> str: ...


class _Limited(httpx2.AsyncByteStream):
    """A response body that ends the request when it grows too large."""

    def __init__(self, inner: httpx2.AsyncByteStream) -> None:
        self.inner = inner

    async def __aiter__(self) -> AsyncIterator[bytes]:
        received = 0
        async for chunk in self.inner:
            received += len(chunk)
            if received > MAX_REPLY_BYTES:
                raise ProviderError("reply too large")
            yield chunk

    async def aclose(self) -> None:
        await self.inner.aclose()


async def _limit(response: httpx2.Response) -> None:
    # Compression is not asked for. Refusing it keeps the received size equal to the real one.
    if response.headers.get("content-encoding", "identity").lower() != "identity":
        raise ProviderError("compressed reply")
    if isinstance(response.stream, httpx2.AsyncByteStream):
        response.stream = _Limited(response.stream)


def _call[T](work: Callable[[httpx2.AsyncClient], Awaitable[T]], timeout: float) -> T:
    """Run one exchange, retries included, within `timeout` seconds.

    Redirects are not followed, since they would carry the key to another server. The body is
    hostile input for the SDK too, so any error it causes means "no usable answer".
    """

    async def bounded() -> T:
        client = httpx2.AsyncClient(
            timeout=timeout,
            follow_redirects=False,
            headers={"Accept-Encoding": "identity"},
            event_hooks={"response": [_limit]},
        )
        async with asyncio.timeout(timeout), client:
            return await work(client)

    try:
        return asyncio.run(bounded())
    except ProviderError:
        raise
    except TimeoutError, httpx2.TimeoutException, anthropic.APITimeoutError:
        raise ProviderError("timeout") from None
    except anthropic.APIStatusError as exc:
        raise ProviderError(f"http {exc.status_code}") from None
    except httpx2.HTTPError, anthropic.APIConnectionError:
        raise ProviderError("connection") from None
    except Exception:
        raise ProviderError("malformed reply") from None


class Anthropic:
    name: ProviderName = "anthropic"

    def __init__(self, model: str, key: str, base_url: str | None, timeout: float) -> None:
        self.model = model
        self._key = key
        self._base_url = base_url
        self._timeout = timeout

    def complete(self, system: str, user: str, schema: dict[str, Any]) -> str:
        async def ask(http: httpx2.AsyncClient) -> str:
            client = anthropic.AsyncAnthropic(
                api_key=self._key,
                base_url=self._base_url,
                timeout=self._timeout,
                max_retries=1,
                http_client=http,
                default_headers={"Accept-Encoding": "identity"},
            )
            reply = await client.messages.create(
                model=self.model,
                max_tokens=MAX_TOKENS,
                system=system,
                messages=[{"role": "user", "content": user}],
                output_config={
                    "effort": "medium",
                    "format": {"type": "json_schema", "schema": schema},
                },
            )
            if reply.stop_reason != "end_turn":
                known = reply.stop_reason in STOPS
                raise ProviderError(f"stopped: {reply.stop_reason if known else 'other'}")
            return "".join(block.text for block in reply.content if block.type == "text")

        return _call(ask, self._timeout)


def _post(url: str, headers: dict[str, str], body: dict[str, Any], timeout: float) -> Any:
    async def ask(client: httpx2.AsyncClient) -> Any:
        response = await client.post(url, headers=headers, json=body)
        if response.status_code != 200:
            raise ProviderError(f"http {response.status_code}")
        return response.json()

    return _call(ask, timeout)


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
