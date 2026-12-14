"""Packs/config are found from a non-editable install run inside a checkout (as in CI)."""

from __future__ import annotations

from pathlib import Path

from privtrace.core import config


def test_dirs_found_from_cwd_when_package_is_installed_elsewhere(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    (repo / "packs").mkdir(parents=True)
    (repo / "config").mkdir()
    (repo / "backend").mkdir()
    monkeypatch.setattr(config, "_REPO_ROOT", tmp_path / "site-packages")  # no packs/ there
    monkeypatch.chdir(repo / "backend")
    assert config._default_packs_dir() == (repo / "packs").resolve()
    assert config._default_config_dir() == (repo / "config").resolve()


def test_docker_fallback(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "_REPO_ROOT", tmp_path / "nowhere")
    monkeypatch.chdir(tmp_path)
    result = config._default_packs_dir()
    # With bundled packs_data the wheel fallback is used instead of /app/packs;
    # in a source checkout packs_data/ exists as a package directory.
    assert result.is_dir(), f"expected a directory, got {result}"
