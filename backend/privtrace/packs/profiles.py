"""Sector profiles (presets of packs) from `config/profiles.yaml`."""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict

from privtrace.core.config import get_settings


class Profile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    description: str = ""
    packs: list[str]


def load_profiles(path: Path | None = None) -> list[Profile]:
    path = path or get_settings().config_dir / "profiles.yaml"
    if not path.is_file():
        return []
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return [Profile.model_validate(p) for p in data.get("profiles", [])]


def get_profile(profile_id: str) -> Profile | None:
    return next((p for p in load_profiles() if p.id == profile_id), None)
