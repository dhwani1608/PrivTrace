"""Model router: task -> model and generation settings, from `config/models.yaml`.

Model ids live in config, never in code. Env overrides: `PRIVTRACE_MODEL_<TASK>`, `GEMINI_MODEL`
(legacy, applies to `explain`), `AI_BACKEND` (`gemini_api` | `vertex`).
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field

from privtrace.core.config import get_settings

Backend = Literal["gemini_api", "vertex"]


class TaskConfig(BaseModel):
    model: str
    max_output_tokens: int = 1024
    temperature: float = 0.2
    max_steps: int = 12
    timeout_s: float = 60.0


class VertexConfig(BaseModel):
    location: str = "asia-south1"
    project_env: str = "GOOGLE_CLOUD_PROJECT"

    @property
    def project(self) -> str | None:
        return os.environ.get(self.project_env)


class RouterConfig(BaseModel):
    backend: Backend = "gemini_api"
    vertex: VertexConfig = Field(default_factory=VertexConfig)
    tasks: dict[str, TaskConfig]

    def task(self, name: str) -> TaskConfig:
        base = self.tasks.get(name) or self.tasks["explain"]
        override = os.environ.get(f"PRIVTRACE_MODEL_{name.upper()}")
        if not override and name in ("explain", "classify"):
            override = get_settings().gemini_model if name == "explain" else None
        return base.model_copy(update={"model": override}) if override else base

    @property
    def active_backend(self) -> Backend:
        env = os.environ.get("AI_BACKEND")
        return env if env in ("gemini_api", "vertex") else self.backend  # type: ignore[return-value]


DEFAULT = RouterConfig(tasks={"explain": TaskConfig(model="gemini-3.8-flash")})


@lru_cache
def load_router(path: str | None = None) -> RouterConfig:
    p = Path(path) if path else get_settings().config_dir / "models.yaml"
    if not p.is_file():
        return DEFAULT
    data: dict[str, Any] = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    return RouterConfig.model_validate(data)


def make_genai_client(timeout_s: float = 60.0):
    """google-genai client for the configured backend. Vertex keeps processing in asia-south1."""
    from google import genai
    from google.genai import types

    router = load_router()
    opts = types.HttpOptions(timeout=int(timeout_s * 1000))
    if router.active_backend == "vertex":
        return genai.Client(vertexai=True, project=router.vertex.project, location=router.vertex.location, http_options=opts)
    key = get_settings().gemini_api_key
    if not key:
        raise RuntimeError("GEMINI_API_KEY is not set (or use AI_BACKEND=vertex)")
    return genai.Client(api_key=key, http_options=opts)


def ai_available() -> bool:
    s = get_settings()
    if not s.ai_enabled:
        return False
    return load_router().active_backend == "vertex" or bool(s.gemini_api_key)
