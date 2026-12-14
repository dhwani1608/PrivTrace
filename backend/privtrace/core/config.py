"""Runtime configuration, loaded from environment variables / `.env`."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

# backend/privtrace/core/config.py -> repo root is three parents above `privtrace/`
_REPO_ROOT = Path(__file__).resolve().parents[3]


def _bundled_data_dir(pkg_subpackage: str) -> Path | None:
    """Return a data directory bundled inside the installed wheel, or None."""
    try:
        from importlib.resources import files
        ref = files(pkg_subpackage)
        path = Path(str(ref))
        return path if path.is_dir() else None
    except Exception:
        return None


def _find_dir(name: str) -> Path:
    """Locate a top-level `name/` directory (`packs`, `config`).

    Order: the repo root of an editable/source checkout; then the current directory and its
    parents (a non-editable `pip install ./backend` run from inside a checkout, e.g. in CI);
    bundled package data (wheel install); finally `/app/<name>` inside the Docker image.
    """
    candidates = [_REPO_ROOT / name]
    cwd = Path.cwd().resolve()
    candidates += [d / name for d in (cwd, *cwd.parents)]
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    # Fall back to data bundled in the wheel (pip / pipx / uvx install)
    bundled = _bundled_data_dir(f"privtrace.{name}_data")
    if bundled is not None:
        return bundled
    return Path("/app") / name


def _default_packs_dir() -> Path:
    return _find_dir("packs")


def _default_config_dir() -> Path:
    return _find_dir("config")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="", env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )

    app_env: str = Field(default="local", alias="APP_ENV")
    packs_dir: Path = Field(default_factory=_default_packs_dir, alias="PRIVTRACE_PACKS_DIR")
    config_dir: Path = Field(default_factory=_default_config_dir, alias="PRIVTRACE_CONFIG_DIR")

    static_dir: Path | None = Field(default=None, alias="PRIVTRACE_STATIC_DIR")
    database_url: str | None = Field(default=None, alias="DATABASE_URL")
    redis_url: str | None = Field(default=None, alias="REDIS_URL")

    # Gemini is optional: scans complete without it, just without AI explanations.
    gemini_api_key: str | None = Field(default=None, alias="GEMINI_API_KEY")
    gemini_model: str | None = Field(default=None, alias="GEMINI_MODEL")
    ai_enabled: bool = Field(default=True, alias="PRIVTRACE_AI_ENABLED")

    # Hard limits that protect customer code.
    max_snippet_lines: int = Field(default=40, alias="PRIVTRACE_MAX_SNIPPET_LINES")
    max_upload_mb: int = Field(default=50, alias="PRIVTRACE_MAX_UPLOAD_MB")

    # Shared secret for `privtrace ci --upload` (dashboard history). Unset = uploads disabled.
    ci_upload_token: str | None = Field(default=None, alias="PRIVTRACE_CI_TOKEN")

    # Autopilot PRs through a GitHub App (contents: write, pull_requests: write). Unset = patch files.
    github_app_id: str | None = Field(default=None, alias="PRIVTRACE_GITHUB_APP_ID")
    github_app_private_key: str | None = Field(default=None, alias="PRIVTRACE_GITHUB_APP_PRIVATE_KEY")

    # Erasure Proof Certificates: Cloud KMS asymmetric key (EC_SIGN_P256_SHA256) version name.
    # Unset = a local dev key (PRIVTRACE_SIGNING_KEY_FILE, generated on first use).
    kms_key_version: str | None = Field(default=None, alias="PRIVTRACE_KMS_KEY_VERSION")
    signing_key_file: Path = Field(default=Path(".privtrace/signing-key.pem"), alias="PRIVTRACE_SIGNING_KEY_FILE")
    public_base_url: str = Field(default="http://localhost:8000", alias="PRIVTRACE_PUBLIC_URL")

    # Admin pages (AI Economics, feedback precision, traction). Unset: admin API only when APP_ENV=local.
    admin_token: str | None = Field(default=None, alias="PRIVTRACE_ADMIN_TOKEN")

    cors_origins: list[str] = Field(
        default_factory=lambda: ["http://localhost:5173", "http://127.0.0.1:5173"],
        alias="PRIVTRACE_CORS_ORIGINS",
    )

    @property
    def gemini_configured(self) -> bool:
        return bool(self.ai_enabled and self.gemini_api_key and self.gemini_model)


@lru_cache
def get_settings() -> Settings:
    return Settings()
