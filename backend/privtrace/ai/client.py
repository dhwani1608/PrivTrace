"""Transport to Gemini via the official google-genai SDK, with structured JSON output.

`RoutedTransport` picks the model per task from `config/models.yaml` (Vertex AI asia-south1 or the
Gemini API) and records `usage_metadata` (input / output / cached tokens) and latency of every
response in `last_usage`, which the gateway turns into cost records.

Kept tiny and swappable: tests inject a fake transport that records payloads.
"""

from __future__ import annotations

import time
from typing import Any, Protocol

from pydantic import BaseModel

from privtrace.ai.prompts import SYSTEM
from privtrace.ai.router import RouterConfig, load_router, make_genai_client


class Transport(Protocol):
    model: str

    def generate_json(self, prompt: str, schema: type[BaseModel]) -> str:
        """Send `prompt` and return raw JSON text conforming to `schema`."""
        ...


def usage_from(resp: Any) -> dict[str, int]:
    u = getattr(resp, "usage_metadata", None)
    if u is None:
        return {"input_tokens": 0, "output_tokens": 0, "cached_tokens": 0}
    return {
        "input_tokens": int(getattr(u, "prompt_token_count", 0) or 0),
        "output_tokens": int((getattr(u, "candidates_token_count", 0) or 0) + (getattr(u, "thoughts_token_count", 0) or 0)),
        "cached_tokens": int(getattr(u, "cached_content_token_count", 0) or 0),
    }


class RoutedTransport:
    """One transport, many models: `generate_json(prompt, schema, task=...)` routes per task."""

    def __init__(self, router: RouterConfig | None = None, *, client_factory: Any = None, credentials: Any = None):
        from google.genai import types

        self._types = types
        self.router = router or load_router()
        self._factory = client_factory or (lambda location: make_genai_client(
            timeout_s=60, location=location, credentials=credentials))
        self._clients: dict[str | None, Any] = {}
        self.model = self.router.resolve("explain").model
        self.last_usage: dict[str, Any] | None = None

    def _client(self, location: str | None) -> Any:
        if location not in self._clients:
            self._clients[location] = self._factory(location)
        return self._clients[location]

    def generate_json(self, prompt: str, schema: type[BaseModel], task: str = "explain") -> str:
        rt = self.router.resolve(task)
        t0 = time.monotonic()
        resp = self._client(rt.location).models.generate_content(
            model=rt.model,
            contents=prompt,
            config=self._types.GenerateContentConfig(
                system_instruction=SYSTEM,  # identical prefix on every call: eligible for implicit caching
                response_mime_type="application/json",
                response_schema=schema,
                temperature=rt.config.temperature,
                max_output_tokens=rt.config.max_output_tokens,
            ),
        )
        self.last_usage = {"task": task, "model": rt.model, "backend": rt.backend, "location": rt.location,
                           "latency_ms": int((time.monotonic() - t0) * 1000), **usage_from(resp)}
        return resp.text or ""


# Backwards-compatible name: a single fixed model (used by older call sites / tests).
class GeminiTransport(RoutedTransport):
    def __init__(self, api_key: str, model: str, timeout_s: float = 30.0):
        from google import genai
        from google.genai import types

        router = load_router().model_copy(deep=True)
        for cfg in router.tasks.values():
            cfg.model = cfg.gemini_api_model = model
        client = genai.Client(api_key=api_key, http_options=types.HttpOptions(timeout=int(timeout_s * 1000)))
        super().__init__(router.model_copy(update={"backend": "gemini_api"}), client_factory=lambda _loc: client)
        self.model = model
