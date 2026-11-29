"""Model router: task -> (model, location) and generation settings, from `config/models.yaml`.

Model ids live in config, never in code. Env overrides: `PRIVTRACE_MODEL_<TASK>=<model>[@<location>]`,
`GEMINI_MODEL` (legacy: applies to `explain` on the Gemini API backend), `AI_BACKEND`
(`gemini_api` | `vertex`).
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
    gemini_api_model: str | None = None
    location: str | None = Field(default=None, description="Vertex location override, e.g. 'global'.")
    max_output_tokens: int = 1024
    temperature: float = 0.2
    max_steps: int = 12
    timeout_s: float = 60.0


class ResolvedTask(BaseModel):
    task: str
    backend: Backend
    model: str
    location: str | None  # Vertex only
    config: TaskConfig


class VertexConfig(BaseModel):
    location: str = "asia-south1"
    project_env: str = "GOOGLE_CLOUD_PROJECT"
    default_project: str | None = None

    @property
    def project(self) -> str | None:
        return os.environ.get(self.project_env) or self.default_project


class RouterConfig(BaseModel):
    backend: Backend = "gemini_api"
    vertex: VertexConfig = Field(default_factory=VertexConfig)
    tasks: dict[str, TaskConfig]

    @property
    def active_backend(self) -> Backend:
        env = os.environ.get("AI_BACKEND")
        return env if env in ("gemini_api", "vertex") else self.backend  # type: ignore[return-value]

    def task(self, name: str) -> TaskConfig:
        return self.tasks.get(name) or self.tasks["explain"]

    def resolve(self, name: str, backend: Backend | None = None) -> ResolvedTask:
        backend = backend or self.active_backend
        cfg = self.task(name)
        model = cfg.gemini_api_model if backend == "gemini_api" and cfg.gemini_api_model else cfg.model
        location = cfg.location or self.vertex.location
        override = os.environ.get(f"PRIVTRACE_MODEL_{name.upper()}")
        if not override and name == "explain" and backend == "gemini_api":
            override = get_settings().gemini_model
        if override:
            model, _, loc = override.partition("@")
            location = loc or location
        return ResolvedTask(task=name, backend=backend, model=model,
                            location=location if backend == "vertex" else None, config=cfg)


@lru_cache
def load_router(path: str | None = None) -> RouterConfig:
    p = Path(path) if path else get_settings().config_dir / "models.yaml"
    if not p.is_file():
        raise FileNotFoundError(f"model config not found: {p} (set PRIVTRACE_CONFIG_DIR)")
    data: dict[str, Any] = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    return RouterConfig.model_validate(data)


def parse_model_spec(spec: str) -> tuple[str, str | None]:
    """'<model>@global' -> ('<model>', 'global')."""
    model, _, loc = spec.partition("@")
    return model, loc or None


_clients: dict[tuple[str, str | None], Any] = {}


def make_genai_client(timeout_s: float = 60.0, *, backend: Backend | None = None, location: str | None = None,
                      credentials: Any = None):
    """google-genai client for the configured backend. Vertex defaults to asia-south1 (data in India)."""
    from google import genai
    from google.genai import types

    router = load_router()
    backend = backend or router.active_backend
    opts = types.HttpOptions(timeout=int(timeout_s * 1000))
    if backend == "vertex":
        return genai.Client(vertexai=True, project=router.vertex.project, location=location or router.vertex.location,
                            http_options=opts, credentials=credentials)
    key = get_settings().gemini_api_key
    if not key:
        raise RuntimeError("GEMINI_API_KEY is not set (or use AI_BACKEND=vertex)")
    return genai.Client(api_key=key, http_options=opts)


def gcloud_credentials():
    """Short-lived credentials from `gcloud auth print-access-token` (local evals without ADC)."""
    import shutil
    import subprocess

    from google.oauth2.credentials import Credentials

    exe = shutil.which("gcloud") or shutil.which("gcloud.cmd")
    if not exe:
        raise RuntimeError("gcloud not found")
    token = subprocess.run([exe, "auth", "print-access-token"], capture_output=True, text=True, timeout=60, check=True).stdout.strip()
    return Credentials(token=token)


@lru_cache
def _adc_available() -> bool:
    try:
        import google.auth

        google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
        return True
    except Exception:  # no service account / ADC: AI stays off, scans still complete
        return False


def ai_available(settings: Any = None) -> bool:
    s = settings or get_settings()
    if not s.ai_enabled:
        return False
    if load_router().active_backend == "vertex":
        return _adc_available()
    return bool(s.gemini_api_key)
