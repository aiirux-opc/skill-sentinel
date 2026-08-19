from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Optional

from .installer import InstallError, install_scanned
from .platforms import TARGETS, get_target
from .reports import to_markdown, write_report
from .scanner import SkillScanner
from .sources import SourceError, acquire


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="skill-sentinel", description="Skill Sentinel 安装前 Skill 安全扫描器")
    parser.add_argument("--version", action="version", version="skill-sentinel 0.1.0")
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("scan", "install"):
        cmd = sub.add_parser(command, help=f"{command} Skill")
        cmd.add_argument("source", help="Skill 目录、ZIP 文件或 Git URL")
        cmd.add_argument("--skill-path", help="来源中包含多个 Skill 时，指定相对路径")
        cmd.add_argument("--output", help="报告文件或报告目录")
        cmd.add_argument("--format", choices=("markdown", "json", "both"), default="both")
    install = sub.choices["install"]
    install.add_argument("--target", required=True, help=f"目标平台：{', '.join(sorted(TARGETS))}")
    install.add_argument("--scope", choices=("user", "project"), default="user")
    install.add_argument("--project", help="项目级安装的项目根目录")
    install.add_argument("--overwrite", action="store_true", help="允许替换同名 Skill，并保留备份")
    return parser


def _scan_source(source: str, skill_path: Optional[str]):
    bundle = acquire(source, skill_path)
    scanner = SkillScanner()
    result = scanner.scan(bundle.root, source=bundle.source, source_kind=bundle.source_kind, source_revision=bundle.revision)
    return bundle, result


def _emit(result, output: Optional[str], fmt: str) -> None:
    if output:
        paths = write_report(result, output, fmt)
        print("报告：")
        for path in paths:
            print(f"  {path}")
    elif fmt == "json":
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(to_markdown(result))


def main(argv: Optional[list[str]] = None) -> int:
    args = _parser().parse_args(argv)
    try:
        bundle, result = _scan_source(args.source, args.skill_path)
        with bundle:
            _emit(result, args.output, args.format)
            print(f"决定：{result.decision}；风险等级：{result.max_severity}", file=sys.stderr)
            if args.command == "scan":
                return 0 if result.decision != "BLOCK" else 2
            target = get_target(args.target)
            if result.decision == "BLOCK":
                print("安全扫描阻止安装；目标平台目录未发生变化。", file=sys.stderr)
                return 2
            destination, reports = install_scanned(
                bundle.root,
                result,
                target,
                scope=args.scope,
                project=args.project,
                report_dir=args.output if args.output and not Path(args.output).suffix else None,
                overwrite=args.overwrite,
            )
            print(f"已安装到：{destination}")
            for report in reports:
                print(f"报告：{report}")
            return 0
    except (SourceError, InstallError, ValueError, OSError) as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
