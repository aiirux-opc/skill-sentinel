from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from .models import ScanResult


def to_markdown(result: ScanResult) -> str:
    data = result.to_dict()
    lines = [
        "# Skill Sentinel Security Report",
        "",
        f"- Skill：`{data['skill']}`",
        f"- 来源：`{data['source']}`（{data['source_kind']}）",
        f"- 扫描器：`{data['scanner_version']}`",
        f"- 扫描文件：`{data['files_scanned']}`",
        f"- 内容 SHA-256：`{data['content_sha256']}`",
        f"- 风险等级：**{data['risk_level']}**",
        f"- 安装决定：**{data['decision']}**",
        "",
        "## 统计",
        "",
        "| 等级 | 数量 |",
        "|---|---:|",
    ]
    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        lines.append(f"| {severity} | {data['counts'].get(severity, 0)} |")
    lines.extend(["", "## 发现", ""])
    if not data["findings"]:
        lines.append("未发现触发规则的问题。")
    else:
        for index, finding in enumerate(data["findings"], 1):
            location = finding["file"] + (f":{finding['line']}" if finding["line"] else "")
            lines.extend([
                f"### {index}. {finding['severity']} — `{finding['rule_id']}`",
                "",
                f"- 位置：`{location}`",
                f"- 类别：{finding['category']}",
                f"- 说明：{finding['message']}",
                f"- 证据摘要：`{finding['evidence']}`",
                f"- 建议：{finding['recommendation']}",
                "",
            ])
    if data["errors"]:
        lines.extend(["## 扫描错误", "", *[f"- {error}" for error in data["errors"]], ""])
    lines.extend([
        "## 边界",
        "",
        "本报告只做静态安装前审计；扫描器不会执行候选 Skill 的脚本。扫描失败按阻止安装处理。",
        "",
    ])
    return "\n".join(lines)


def write_report(result: ScanResult, output: str | Path, fmt: str = "both") -> tuple[Path, ...]:
    path = Path(output).expanduser()
    if path.suffix.lower() in {".json", ".md", ".markdown"}:
        path.parent.mkdir(parents=True, exist_ok=True)
        targets = (path,)
    else:
        path.mkdir(parents=True, exist_ok=True)
        stem = f"{result.skill_name}-{result.content_sha256[:12]}"
        targets = tuple(path / f"{stem}{suffix}" for suffix in ((".json", ".md") if fmt == "both" else ((".json",) if fmt == "json" else (".md",))))
    written = []
    for target in targets:
        target.write_text(json.dumps(result.to_dict(), ensure_ascii=False, indent=2) + "\n" if target.suffix == ".json" else to_markdown(result), encoding="utf-8")
        written.append(target)
    return tuple(written)
