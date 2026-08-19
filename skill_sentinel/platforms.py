from __future__ import annotations

import os
import platform
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, Optional


@dataclass(frozen=True)
class PlatformTarget:
    key: str
    label: str
    user_dir: str
    project_dir: str
    notes: str

    def user_path(self) -> Path:
        return Path(os.path.expanduser(self.user_dir))

    def project_path(self, project: Optional[str]) -> Path:
        if not project:
            raise ValueError(f"目标 {self.key} 需要 --project 才能安装项目级 Skill")
        return Path(project).expanduser().resolve() / self.project_dir


TARGETS: Dict[str, PlatformTarget] = {
    "codex": PlatformTarget("codex", "Codex", "~/.codex/skills", ".codex/skills", "Codex 用户级或项目级 Skill 目录"),
    "claude-code": PlatformTarget("claude-code", "Claude Code", "~/.claude/skills", ".claude/skills", "Claude Code 用户级或项目级 Skill 目录"),
    "cursor": PlatformTarget("cursor", "Cursor", "~/.cursor/skills", ".cursor/skills", "Cursor 用户级或项目级 Skill 目录"),
    "workbuddy": PlatformTarget("workbuddy", "WorkBuddy", "~/.workbuddy/skills", ".workbuddy/skills", "WorkBuddy 桌面端 Skill 目录；界面上传需使用导出包"),
    "codebuddy-code": PlatformTarget("codebuddy-code", "CodeBuddy Code", "~/.codebuddy/skills", ".codebuddy/skills", "CodeBuddy Code 用户级或项目级 Skill 目录"),
}


ALIASES = {
    "claude": "claude-code",
    "claudecode": "claude-code",
    "workbuddy-desktop": "workbuddy",
    "codebuddy": "codebuddy-code",
}


def get_target(name: str) -> PlatformTarget:
    key = ALIASES.get(name.lower(), name.lower())
    if key == "auto":
        raise ValueError("自动识别目标不够安全，请明确指定平台")
    try:
        return TARGETS[key]
    except KeyError as exc:
        available = ", ".join(sorted(TARGETS))
        raise ValueError(f"未知目标平台：{name}；可选：{available}") from exc


def target_paths(target: PlatformTarget, project: Optional[str], scope: str) -> Path:
    if scope == "user":
        return target.user_path()
    if scope == "project":
        return target.project_path(project)
    raise ValueError("scope 必须是 user 或 project")
