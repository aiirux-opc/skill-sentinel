from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Optional

from .models import ScanResult
from .platforms import PlatformTarget, target_paths
from .reports import write_report


class InstallError(RuntimeError):
    pass


def install_scanned(
    root: Path,
    result: ScanResult,
    target: PlatformTarget,
    scope: str = "user",
    project: Optional[str] = None,
    report_dir: Optional[str] = None,
    overwrite: bool = False,
) -> tuple[Path, tuple[Path, ...]]:
    if result.decision == "BLOCK":
        raise InstallError("安全扫描决定阻止安装")
    destination_root = target_paths(target, project, scope)
    destination_root.mkdir(parents=True, exist_ok=True)
    destination = destination_root / result.skill_name
    if destination.exists() and not overwrite:
        raise InstallError(f"目标 Skill 已存在：{destination}；如需替换请明确使用 --overwrite")

    temp_parent = destination_root.parent
    staging = Path(tempfile.mkdtemp(prefix=f".skill-sentinel-{result.skill_name}-", dir=str(temp_parent)))
    staged_skill = staging / result.skill_name
    backup: Path | None = None
    try:
        shutil.copytree(root, staged_skill, symlinks=False)
        if destination.exists():
            backup = destination_root / f".{result.skill_name}.skill-sentinel-backup"
            if backup.exists():
                shutil.rmtree(backup)
            destination.rename(backup)
        staged_skill.rename(destination)
    except Exception as exc:
        if destination.exists() and backup is not None:
            shutil.rmtree(destination)
        if backup is not None and backup.exists() and not destination.exists():
            backup.rename(destination)
        raise InstallError(f"原子安装失败：{exc}") from exc
    finally:
        shutil.rmtree(staging, ignore_errors=True)

    reports = write_report(result, report_dir or str(Path.home() / ".skill-sentinel" / "reports"), "both")
    manifest_dir = Path.home() / ".skill-sentinel"
    manifest_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = manifest_dir / "install-manifest.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {}
    except json.JSONDecodeError:
        manifest = {}
    manifest.setdefault("schema_version", "1.0")
    manifest.setdefault("installs", []).append({
        "skill": result.skill_name,
        "target": target.key,
        "scope": scope,
        "destination": str(destination),
        "content_sha256": result.content_sha256,
        "decision": result.decision,
        "report": [str(path) for path in reports],
    })
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return destination, reports
