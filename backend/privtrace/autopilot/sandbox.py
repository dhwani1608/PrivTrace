"""A disposable copy of the repository that Autopilot edits.

Every tool the agent can call is a method here, scoped to `root`:
- paths are resolved inside the sandbox (no `..`, no absolute paths, no symlinks out);
- what the model *reads* is redacted and windowed (≤ 120 lines per read, ≤ 30 search hits);
- patches are search/replace blocks matched against the redacted view and applied to the real
  file line by line, so identifiers never have to be sent to the model to be preserved;
- tests run with a timeout and a scrubbed environment (no API keys, no proxies).

The sandbox directory is deleted by `close()` (or the context manager).
"""

from __future__ import annotations

import difflib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from privtrace.core.redaction import redact
from privtrace.scanner.fetch import SKIP_DIRS

MAX_READ_LINES = 120
MAX_SEARCH_HITS = 30
_REDACTED = re.compile(r"\[REDACTED(:[A-Z_]+)?\]")


class SandboxError(ValueError):
    """A tool call the sandbox refuses (bad path, ambiguous patch...). Reported back to the model."""


@dataclass
class TestRun:
    command: str
    ok: bool
    returncode: int | None
    output_tail: str  # redacted
    skipped: bool = False


@dataclass
class Sandbox:
    source: Path
    root: Path = field(init=False)
    test_command: list[str] | None = None
    test_timeout_s: int = 300
    _original: dict[str, str] = field(default_factory=dict, init=False)

    def __post_init__(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="privtrace-autopilot-"))
        shutil.copytree(self.source, self.root, dirs_exist_ok=True,
                        ignore=shutil.ignore_patterns(*SKIP_DIRS - {".git"}, ".git"))
        if self.test_command is None:
            self.test_command = detect_test_command(self.root)

    # ------------------------------------------------------------ lifecycle
    def close(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)

    def __enter__(self) -> Sandbox:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # ------------------------------------------------------------ paths
    def resolve(self, rel: str) -> Path:
        rel = rel.replace("\\", "/").lstrip("/")
        if not rel or rel.startswith("..") or "/../" in f"/{rel}/" or re.match(r"^[A-Za-z]:", rel):
            raise SandboxError(f"path {rel!r} is outside the repository")
        p = (self.root / rel).resolve()
        if self.root.resolve() not in p.parents and p != self.root.resolve():
            raise SandboxError(f"path {rel!r} is outside the repository")
        return p

    def files(self) -> list[str]:
        out = []
        for p in sorted(self.root.rglob("*")):
            if p.is_file() and not any(part in SKIP_DIRS for part in p.relative_to(self.root).parts):
                out.append(p.relative_to(self.root).as_posix())
        return out

    # ------------------------------------------------------------ tools (model-facing, redacted)
    def read_file(self, path: str, start_line: int = 1, end_line: int | None = None) -> str:
        p = self.resolve(path)
        if not p.is_file():
            raise SandboxError(f"no such file: {path}")
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        start = max(1, int(start_line))
        end = min(len(lines), int(end_line) if end_line else start + MAX_READ_LINES - 1, start + MAX_READ_LINES - 1)
        body = "\n".join(f"{i:>5}| {redact(lines[i - 1])}" for i in range(start, end + 1))
        more = f"\n... ({len(lines) - end} more lines; read again with start_line={end + 1})" if end < len(lines) else ""
        return f"{path} lines {start}-{end} of {len(lines)} (identifiers redacted):\n{body}{more}"

    def search_code(self, pattern: str, glob: str | None = None) -> str:
        try:
            rx = re.compile(pattern)
        except re.error as e:
            raise SandboxError(f"invalid regex: {e}") from e
        hits: list[str] = []
        for rel in self.files():
            if glob and not Path(rel).match(glob):
                continue
            try:
                text = (self.root / rel).read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            for n, line in enumerate(text.splitlines(), 1):
                if rx.search(line):
                    hits.append(f"{rel}:{n}: {redact(line.strip())[:160]}")
                    if len(hits) >= MAX_SEARCH_HITS:
                        return "\n".join(hits) + f"\n... (stopped at {MAX_SEARCH_HITS} hits)"
        return "\n".join(hits) or "no matches"

    def propose_patch(self, path: str, search: str, replace: str) -> str:
        """Replace the block of lines matching `search` (as seen in read_file, without line numbers)."""
        if _REDACTED.search(replace):
            raise SandboxError("replacement contains a [REDACTED] placeholder; rewrite the code without copying redacted values")
        p = self.resolve(path)
        if not p.is_file():
            if search.strip():
                raise SandboxError(f"no such file: {path}")
            self._remember(path, "")
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(replace if replace.endswith("\n") else replace + "\n", encoding="utf-8")
            return f"created {path}"
        real = p.read_text(encoding="utf-8").splitlines(keepends=True)
        shown = [redact(x.rstrip("\r\n")).strip() for x in real]
        want = [x.strip() for x in _strip_line_numbers(search).splitlines() if x.strip()]
        if not want:
            raise SandboxError("search block is empty")
        starts = [i for i in range(len(shown)) if _matches(shown, i, want)]
        if not starts:
            raise SandboxError("search block not found; copy it exactly from read_file (without line numbers)")
        if len(starts) > 1:
            raise SandboxError(f"search block matches {len(starts)} places; include more surrounding lines")
        i = starts[0]
        j = _span_end(shown, i, want)
        indent = re.match(r"\s*", real[i]).group(0)
        new_lines = _reindent(replace, indent)
        self._remember(path, "".join(real))
        p.write_text("".join(real[:i] + new_lines + real[j:]), encoding="utf-8")
        return f"patched {path} lines {i + 1}-{j}"

    def run_tests(self) -> TestRun:
        if not self.test_command:
            return TestRun(command="", ok=True, returncode=None, output_tail="no test suite found", skipped=True)
        env = {k: v for k, v in os.environ.items()
               if not re.search(r"(KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL|PROXY)", k, re.I)}
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        try:
            r = subprocess.run(self.test_command, cwd=self.root, capture_output=True, text=True,
                               timeout=self.test_timeout_s, env=env, errors="replace")
        except subprocess.TimeoutExpired:
            return TestRun(" ".join(self.test_command), False, None, f"timed out after {self.test_timeout_s}s")
        except OSError as e:
            return TestRun(" ".join(self.test_command), False, None, f"could not run tests: {type(e).__name__}")
        tail = redact("\n".join((r.stdout + r.stderr).splitlines()[-40:]))
        return TestRun(" ".join(self.test_command), r.returncode == 0, r.returncode, tail)

    # ------------------------------------------------------------ host-side helpers
    def write(self, rel: str, text: str) -> None:
        p = self.resolve(rel)
        self._remember(rel, p.read_text(encoding="utf-8") if p.exists() else "")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")

    def snapshot(self) -> dict[str, str | None]:
        return {rel: ((self.root / rel).read_text(encoding="utf-8") if (self.root / rel).exists() else None) for rel in self._original}

    def restore(self, snap: dict[str, str | None]) -> None:
        for rel in list(self._original):
            p = self.root / rel
            if rel in snap:
                if snap[rel] is None:
                    p.unlink(missing_ok=True)
                else:
                    p.write_text(snap[rel] or "", encoding="utf-8")
            else:  # touched only after the snapshot: back to the original
                orig = self._original[rel]
                if orig == "" and not (self.source / rel).exists():
                    p.unlink(missing_ok=True)
                else:
                    p.write_text(orig, encoding="utf-8")

    def compiles(self) -> tuple[bool, str]:
        for rel in self._original:
            p = self.root / rel
            if p.suffix == ".py" and p.exists():
                try:
                    compile(p.read_text(encoding="utf-8"), rel, "exec")
                except SyntaxError as e:
                    return False, f"{rel}:{e.lineno}: {redact(str(e.msg))[:300]}"
        return True, ""

    def changed_files(self) -> dict[str, str]:
        """rel -> new text, for files that differ from the original repository."""
        out = {}
        for rel in self._original:
            p = self.root / rel
            new = p.read_text(encoding="utf-8") if p.exists() else ""
            old = (self.source / rel).read_text(encoding="utf-8") if (self.source / rel).exists() else ""
            if new != old:
                out[rel] = new
        return out

    def diff(self) -> str:
        parts = []
        for rel, new in sorted(self.changed_files().items()):
            old_p = self.source / rel
            old = old_p.read_text(encoding="utf-8") if old_p.exists() else ""
            parts.append("".join(difflib.unified_diff(old.splitlines(keepends=True), new.splitlines(keepends=True),
                                                      fromfile=f"a/{rel}" if old_p.exists() else "/dev/null", tofile=f"b/{rel}")))
        return "".join(parts)

    def _remember(self, rel: str, text: str) -> None:
        self._original.setdefault(rel.replace("\\", "/").lstrip("/"), text)


def detect_test_command(root: Path) -> list[str] | None:
    has_py_tests = any(root.glob("tests/test_*.py")) or any(root.glob("test_*.py")) or any(root.glob("**/tests/test_*.py"))
    if has_py_tests:
        return [sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider"]
    return None


def _strip_line_numbers(block: str) -> str:
    return "\n".join(re.sub(r"^\s*\d+\|\s?", "", line) for line in block.splitlines())


def _matches(shown: list[str], i: int, want: list[str]) -> bool:
    k = i
    for w in want:
        while k < len(shown) and not shown[k]:
            k += 1  # blank lines in the file are not required in the search block
        if k >= len(shown) or shown[k] != w:
            return False
        k += 1
    return True


def _span_end(shown: list[str], i: int, want: list[str]) -> int:
    k = i
    for _ in want:
        while not shown[k]:
            k += 1
        k += 1
    return k


def _reindent(replace: str, indent: str) -> list[str]:
    lines = _strip_line_numbers(replace).splitlines()
    if not lines:
        return []
    base = min((len(x) - len(x.lstrip()) for x in lines if x.strip()), default=0)
    return [(indent + x[base:] if x.strip() else "") + "\n" for x in lines]
