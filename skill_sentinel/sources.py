from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import urllib.parse
import zipfile
from pathlib import Path
from typing import Iterator, Optional


class SourceError(RuntimeError):
    pass


class SourceBundle:
    """A read-only working snapshot of a candidate Skill."""

    def __init__(self, source: str, source_kind: str, temp_dir: tempfile.TemporaryDirectory[str], root: Path, revision: str | None = None):
        self.source = source
        self.source_kind = source_kind
        self._temp_dir = temp_dir
        self.root = root
        self.revision = revision

    def __enter__(self) -> "SourceBundle":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self._temp_dir.cleanup()


def _is_url(value: str) -> bool:
    parsed = urllib.parse.urlparse(value)
    return parsed.scheme in {"http", "https", "ssh", "git"} or value.startswith("git@")


def _find_skill_root(root: Path, requested: Optional[str] = None) -> Path:
    if requested:
        candidate = (root / requested).resolve()
        if not candidate.is_dir() or not (candidate / "SKILL.md").is_file():
            raise SourceError(f"指定的 Skill 路径无效或缺少 SKILL.md：{requested}")
        if root not in candidate.parents and candidate != root:
            raise SourceError("Skill 路径不能逃逸源目录")
        return candidate

    if (root / "SKILL.md").is_file():
        return root

    candidates = sorted({path.parent for path in root.rglob("SKILL.md")})
    if len(candidates) == 1:
        return candidates[0]
    if not candidates:
        raise SourceError("源中没有找到 SKILL.md")
    raise SourceError("源中发现多个 Skill，请使用 --skill-path 指定其中一个")


def _safe_extract_zip(archive: Path, destination: Path) -> None:
    with zipfile.ZipFile(archive) as handle:
        for info in handle.infolist():
            name = info.filename.replace("\\", "/")
            relative = Path(name)
            if relative.is_absolute() or ".." in relative.parts:
                raise SourceError(f"ZIP 包包含路径穿越条目：{info.filename}")
            mode = (info.external_attr >> 16) & 0o170000
            if mode == 0o120000:
                raise SourceError(f"ZIP 包包含不允许的软链接：{info.filename}")
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            with handle.open(info) as source, target.open("wb") as output:
                shutil.copyfileobj(source, output)


def _copy_local(source: Path, destination: Path) -> Path:
    if source.is_symlink():
        raise SourceError("本地来源本身不能是软链接")
    if source.is_dir():
        copied = destination / source.name
        shutil.copytree(source, copied, symlinks=True)
        return copied
    if source.is_file() and source.suffix.lower() == ".zip":
        _safe_extract_zip(source, destination)
        return destination
    raise SourceError("本地来源必须是 Skill 目录或 ZIP 文件")


def _clone_git(source: str, destination: Path) -> tuple[Path, str]:
    checkout = destination / "repository"
    environment = os.environ.copy()
    environment.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"})
    command = [
        "git",
        "-c",
        "core.hooksPath=/dev/null",
        "clone",
        "--depth",
        "1",
        source,
        str(checkout),
    ]
    try:
        completed = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            env=environment,
            timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SourceError(f"获取 Git 来源失败：{exc}") from exc
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()[-500:]
        raise SourceError(f"获取 Git 来源失败：{detail}")
    try:
        revision = subprocess.check_output(
            ["git", "-C", str(checkout), "rev-parse", "HEAD"],
            text=True,
            env=environment,
            timeout=10,
        ).strip()
    except (OSError, subprocess.SubprocessError) as exc:
        raise SourceError(f"无法固定 Git 版本：{exc}") from exc
    return checkout, revision


def acquire(source: str, skill_path: Optional[str] = None) -> SourceBundle:
    """Create a temporary snapshot without executing candidate Skill code."""
    temp_dir = tempfile.TemporaryDirectory(prefix="skill-sentinel-")
    staging = Path(temp_dir.name)
    revision: str | None = None
    try:
        input_path = Path(source).expanduser()
        if input_path.exists():
            root = _copy_local(input_path.resolve(), staging)
            kind = "zip" if input_path.is_file() else "local"
        elif _is_url(source):
            root, revision = _clone_git(source, staging)
            kind = "git"
        else:
            raise SourceError(f"来源不存在或不是支持的 URL：{source}")
        skill_root = _find_skill_root(root, skill_path)
        return SourceBundle(source, kind, temp_dir, skill_root, revision)
    except Exception:
        temp_dir.cleanup()
        raise
