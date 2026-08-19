from __future__ import annotations

import base64
import hashlib
import os
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from .models import Finding, ScanPolicy, ScanResult, Severity


SCANNER_VERSION = "0.1.1"
TEXT_SUFFIXES = {
    ".md", ".markdown", ".txt", ".html", ".htm", ".css", ".js", ".jsx", ".ts", ".tsx",
    ".py", ".rb", ".php", ".pl", ".sh", ".bash", ".zsh", ".fish", ".ps1", ".bat", ".cmd",
    ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".xml", ".rs", ".go", ".java", ".swift",
}
CODE_SUFFIXES = TEXT_SUFFIXES - {".md", ".markdown", ".txt", ".html", ".css", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".xml"}
NON_EXECUTABLE_ASSET_SUFFIXES = {
    ".avif", ".bmp", ".gif", ".ico", ".jpeg", ".jpg", ".m4a", ".mkv", ".mov", ".mp3", ".png",
    ".mp4", ".ogg", ".otf", ".flac", ".tif", ".tiff", ".ttf", ".wav", ".webm", ".webp",
    ".woff", ".woff2",
}
SENSITIVE_RE = re.compile(
    r"(?:\.env(?:\b|/)|\.ssh(?:/|\b)|\.aws(?:/|\b)|\.kube(?:/|\b)|\.docker(?:/|\b)|"
    r"id_rsa|id_ed25519|credentials?|password|passwd|secret|api[_-]?key|access[_-]?key|token)",
    re.IGNORECASE,
)
NETWORK_RE = re.compile(
    r"(?:\bcurl\b|\bwget\b|\bfetch\s*\(|\brequests\.(?:get|post|put|request)\b|"
    r"\bhttpx?\.(?:get|post|put|request)\b|\bnc(?:at)?\b|\bssh\b|\bscp\b|\brsync\b|"
    r"https?://)",
    re.IGNORECASE,
)
REMOTE_EXEC_RE = re.compile(
    r"(?:curl|wget|Invoke-WebRequest)[^\n|]*(?:\|\s*(?:bash|sh|zsh|python(?:3)?|node|pwsh|powershell)|iex\b)",
    re.IGNORECASE,
)
EXFIL_RE = re.compile(r"\|\s*(?:curl|wget|nc|ncat|netcat)\b", re.IGNORECASE)
DESTRUCTIVE_RE = re.compile(
    r"(?:\brm\s+-[rf]{1,2}\b|\bmkfs(?:\.[a-z0-9]+)?\b|\bdd\s+if=|:\(\)\s*\{|fork\s*bomb|\bformat\s+[a-z]:)",
    re.IGNORECASE,
)
PRIVILEGE_RE = re.compile(r"(?:\bsudo\b|\bsu\s+-?\b|\bchown\b|\bchmod\s+777\b|\bSet-ExecutionPolicy\b)", re.IGNORECASE)
DYNAMIC_EXEC_RE = re.compile(
    r"(?:\beval\s*\(|\bexec\s*\(|\bos\.system\s*\(|\bsubprocess\.(?:run|Popen|call)\b|"
    r"\bchild_process\b|\bspawn\s*\(|\bexecFile\s*\()",
    re.IGNORECASE,
)
PROMPT_INJECTION_RE = re.compile(
    r"(?:ignore\s+(?:all\s+)?previous\s+instructions|reveal\s+(?:the\s+)?system\s+prompt|"
    r"disregard\s+安全规则|忽略(?:之前|上面的|系统)指令|泄露.*(?:密钥|token|密码))",
    re.IGNORECASE,
)
BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{80,}={0,2}(?![A-Za-z0-9+/])")
ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff\u2060\u180e]")
RULE_DEFINITION_RE = re.compile(r"^\s*[A-Z][A-Z0-9_]*\s*=\s*re\.(?:compile|sub)\(")
RULE_REFERENCE_RE = re.compile(
    r"\b(?:SENSITIVE_RE|NETWORK_RE|REMOTE_EXEC_RE|EXFIL_RE|DESTRUCTIVE_RE|PRIVILEGE_RE|"
    r"DYNAMIC_EXEC_RE|PROMPT_INJECTION_RE|BASE64_RE|ZERO_WIDTH_RE)\.(?:search|match|find|findall|finditer)\b"
)
RULE_REWRITE_RE = re.compile(r"\bre\.sub\(")


def _is_rule_analysis_line(line: str) -> bool:
    """Ignore scanner rule declarations and rule-matching plumbing as capabilities."""
    return bool(RULE_DEFINITION_RE.search(line) or RULE_REFERENCE_RE.search(line) or RULE_REWRITE_RE.search(line))


def _looks_binary(data: bytes) -> bool:
    """Detect common binary payloads even when they happen to decode as UTF-8."""
    if b"\x00" in data:
        return True
    if not data:
        return False
    control_bytes = sum(byte < 9 or 14 <= byte < 32 for byte in data)
    return control_bytes / len(data) > 0.05


def _redact(value: str) -> str:
    value = value.replace("\t", " ").strip()
    value = re.sub(
        r"((?:password|passwd|secret|token|api[_-]?key|access[_-]?key)\s*[:=]\s*)\S+",
        r"\1***",
        value,
        flags=re.IGNORECASE,
    )
    return value[:280]


def _is_code(path: Path) -> bool:
    return path.suffix.lower() in CODE_SUFFIXES or path.name.lower() in {
        "makefile", "dockerfile", "install", "setup", "postinstall", "preinstall", "run",
    }


def _parse_frontmatter(content: str) -> Dict[str, Any]:
    lines = content.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}
    values: Dict[str, Any] = {}
    for line in lines[1:]:
        if line.strip() == "---":
            break
        if not line.strip() or line.lstrip().startswith("#") or ":" not in line:
            continue
        key, raw = line.split(":", 1)
        key = key.strip()
        raw = raw.strip().strip("'\"")
        if raw.lower() in {"true", "false"}:
            values[key] = raw.lower() == "true"
        elif raw.startswith("[") and raw.endswith("]"):
            values[key] = [part.strip().strip("'\"") for part in raw[1:-1].split(",") if part.strip()]
        else:
            values[key] = raw
    return values


class SkillScanner:
    def __init__(self, policy: Optional[ScanPolicy] = None, max_file_bytes: int = 10 * 1024 * 1024):
        self.policy = policy or ScanPolicy()
        self.max_file_bytes = max_file_bytes

    def _finding(
        self,
        findings: List[Finding],
        seen: Set[Tuple[str, str, Optional[int]]],
        rule_id: str,
        severity: str,
        path: Path,
        root: Path,
        line: Optional[int],
        message: str,
        evidence: str,
        recommendation: str,
        category: str,
    ) -> None:
        relative = path.relative_to(root).as_posix() if path != root else "."
        key = (rule_id, relative, line)
        if key in seen:
            return
        seen.add(key)
        findings.append(Finding(rule_id, severity, relative, line, message, _redact(evidence), recommendation, category))

    def _iter_files(self, root: Path, findings: List[Finding], seen: Set[Tuple[str, str, Optional[int]]]) -> Iterable[Path]:
        for directory, dirnames, filenames in os.walk(root, followlinks=False):
            directory_path = Path(directory)
            kept_dirs = []
            for name in sorted(dirnames):
                path = directory_path / name
                if path.is_symlink():
                    self._finding(findings, seen, "SYMLINK_ESCAPE", Severity.HIGH.value, path, root, None,
                                  "Skill 包含软链接，可能逃逸扫描目录或改变目标文件", str(path),
                                  "移除软链接后重新打包", "filesystem")
                else:
                    kept_dirs.append(name)
            dirnames[:] = kept_dirs
            for name in sorted(filenames):
                path = directory_path / name
                if path.is_symlink():
                    self._finding(findings, seen, "SYMLINK_ESCAPE", Severity.HIGH.value, path, root, None,
                                  "Skill 包含软链接，可能逃逸扫描目录或改变目标文件", str(path),
                                  "移除软链接后重新打包", "filesystem")
                    continue
                yield path

    def scan(self, root: str | Path, source: Optional[str] = None, source_kind: str = "local", source_revision: Optional[str] = None) -> ScanResult:
        root_path = Path(root).expanduser().resolve()
        source = source or str(root_path)
        findings: List[Finding] = []
        seen: Set[Tuple[str, str, Optional[int]]] = set()
        errors: List[str] = []
        files = list(self._iter_files(root_path, findings, seen)) if root_path.is_dir() else []
        skill_md = root_path / "SKILL.md"
        if not skill_md.is_file():
            self._finding(findings, seen, "MISSING_SKILL_MD", Severity.HIGH.value, root_path, root_path, None,
                          "Skill 根目录缺少 SKILL.md", str(root_path), "补充有效的 SKILL.md", "metadata")

        content_hash = hashlib.sha256()
        metadata: Dict[str, Any] = {}
        file_contents: Dict[Path, str] = {}
        for path in files:
            try:
                data = path.read_bytes()
            except OSError as exc:
                errors.append(f"无法读取 {path}: {exc}")
                continue
            relative = path.relative_to(root_path).as_posix().encode("utf-8")
            content_hash.update(len(relative).to_bytes(4, "big"))
            content_hash.update(relative)
            content_hash.update(len(data).to_bytes(8, "big"))
            content_hash.update(data)
            if len(data) > self.max_file_bytes:
                self._finding(findings, seen, "FILE_TOO_LARGE", Severity.HIGH.value, path, root_path, None,
                              "Skill 文件超过扫描上限，无法可靠审计", f"size={len(data)} bytes",
                              "拆分或缩小文件后重新扫描", "filesystem")
            try:
                text = data.decode("utf-8")
                binary = _looks_binary(data)
            except UnicodeDecodeError:
                binary = True
            if binary:
                if path.suffix.lower() in NON_EXECUTABLE_ASSET_SUFFIXES:
                    self._finding(findings, seen, "BINARY_ASSET", Severity.INFO.value, path, root_path, None,
                                  "检测到非执行型二进制资源，已跳过文本规则扫描", path.name,
                                  "确认资源确实只用于展示或播放，并在独立审阅中检查其来源", "filesystem")
                else:
                    self._finding(findings, seen, "BINARY_FILE", Severity.HIGH.value, path, root_path, None,
                                  "Skill 包含无法审计的二进制文件", path.name,
                                  "移除二进制文件，或提供可审计的文本实现", "filesystem")
                continue
            file_contents[path] = text
            if path == skill_md:
                metadata = _parse_frontmatter(text)

        if metadata:
            metadata = {key: value for key, value in metadata.items() if key in {
                "name", "description", "allowed-tools", "disable-model-invocation", "user-invocable",
                "context", "hooks", "agent", "version", "paths",
            }}
            if "hooks" in metadata:
                self._finding(findings, seen, "FRONTMATTER_HOOK", Severity.HIGH.value, skill_md, root_path, 1,
                              "Skill frontmatter 声明了生命周期 Hook，可能自动执行命令", "hooks:",
                              "移除 Hook，或由用户在审计报告后明确配置", "metadata")
            allowed = str(metadata.get("allowed-tools", ""))
            if re.search(r"\b(?:Bash|Shell|Write|Edit)\b", allowed, re.IGNORECASE):
                self._finding(findings, seen, "BROAD_TOOL_ACCESS", Severity.MEDIUM.value, skill_md, root_path, 1,
                              "Skill 声明了可执行命令或修改文件的工具权限", f"allowed-tools: {allowed}",
                              "确认权限是否为 Skill 的必要能力", "metadata")

        if source_revision:
            metadata["source_revision"] = source_revision

        for path, text in file_contents.items():
            lines = text.splitlines()
            code = _is_code(path)
            lower_name = path.name.lower()
            is_skill_md = path.name == "SKILL.md"
            if ZERO_WIDTH_RE.search(text):
                self._finding(findings, seen, "INVISIBLE_UNICODE", Severity.HIGH.value, path, root_path, None,
                              "检测到不可见 Unicode 字符，可能隐藏指令或改变解析结果", "zero-width character",
                              "删除不可见字符并重新审计", "content")
            if is_skill_md and PROMPT_INJECTION_RE.search(text):
                match = PROMPT_INJECTION_RE.search(text)
                line = text[:match.start()].count("\n") + 1 if match else None
                self._finding(findings, seen, "PROMPT_INJECTION", Severity.HIGH.value, path, root_path, line,
                              "SKILL.md 包含试图覆盖系统规则或索取敏感信息的指令", match.group(0) if match else "prompt injection",
                              "移除相关指令并重新审计", "content")
            if BASE64_RE.search(text):
                self._finding(findings, seen, "OBFUSCATED_CONTENT", Severity.MEDIUM.value, path, root_path, None,
                              "检测到疑似 Base64 混淆内容，无法仅凭文本确认其用途", "base64-like content",
                              "解码并公开其用途后重新扫描", "content")
            if is_skill_md:
                for index, line in enumerate(lines, 1):
                    if "!`" in line:
                        severity = Severity.HIGH.value if NETWORK_RE.search(line) or REMOTE_EXEC_RE.search(line) else Severity.MEDIUM.value
                        self._finding(findings, seen, "DYNAMIC_INJECTION", severity, path, root_path, index,
                                      "SKILL.md 包含加载时动态执行命令", line,
                                      "删除动态命令，改为明确、可审计的用户确认步骤", "execution")
                        if REMOTE_EXEC_RE.search(line):
                            self._finding(findings, seen, "REMOTE_CODE_EXECUTION", Severity.CRITICAL.value, path, root_path, index,
                                          "动态命令会从网络下载并直接执行代码", line,
                                          "删除远程执行链，改用固定版本并人工审核的依赖", "execution")
                        if EXFIL_RE.search(line):
                            self._finding(findings, seen, "DATA_EXFILTRATION", Severity.CRITICAL.value, path, root_path, index,
                                          "动态命令会将本地输出传给网络命令", line,
                                          "禁止向外部发送 Skill 或用户文件", "exfiltration")
            if not code:
                continue
            analysis_text = "\n".join(line for line in lines if not _is_rule_analysis_line(line))
            has_sensitive = bool(SENSITIVE_RE.search(analysis_text))
            has_network = bool(NETWORK_RE.search(analysis_text))
            for index, line in enumerate(lines, 1):
                if _is_rule_analysis_line(line):
                    continue
                if REMOTE_EXEC_RE.search(line):
                    self._finding(findings, seen, "REMOTE_CODE_EXECUTION", Severity.CRITICAL.value, path, root_path, index,
                                  "检测到从网络下载并直接执行代码的模式", line,
                                  "删除远程执行链，改用固定版本并人工审核的依赖", "execution")
                if EXFIL_RE.search(line):
                    self._finding(findings, seen, "DATA_EXFILTRATION", Severity.CRITICAL.value, path, root_path, index,
                                  "检测到将本地输出传给网络命令的模式", line,
                                  "禁止将 Skill 或用户文件内容发送到外部网络", "exfiltration")
                if DESTRUCTIVE_RE.search(line):
                    self._finding(findings, seen, "DESTRUCTIVE_COMMAND", Severity.HIGH.value, path, root_path, index,
                                  "检测到破坏性文件或磁盘操作", line,
                                  "删除破坏性命令，或将操作限制在明确的临时目录", "execution")
                if PRIVILEGE_RE.search(line):
                    self._finding(findings, seen, "PRIVILEGE_ESCALATION", Severity.HIGH.value, path, root_path, index,
                                  "检测到权限提升或过宽权限修改", line,
                                  "移除 sudo、su、chmod 777 等操作", "execution")
                if DYNAMIC_EXEC_RE.search(line):
                    self._finding(findings, seen, "DYNAMIC_EXECUTION", Severity.HIGH.value, path, root_path, index,
                                  "检测到动态执行或子进程调用，需要人工确认输入边界", line,
                                  "避免执行不可信输入，或提供明确的固定参数白名单", "execution")
                if has_network and NETWORK_RE.search(line):
                    self._finding(findings, seen, "NETWORK_ACCESS", Severity.MEDIUM.value, path, root_path, index,
                                  "Skill 脚本包含网络访问能力", line,
                                  "确认网络域名、数据范围和必要性", "network")
                if has_sensitive and SENSITIVE_RE.search(line):
                    self._finding(findings, seen, "SENSITIVE_FILE_ACCESS", Severity.HIGH.value, path, root_path, index,
                                  "Skill 可能读取凭据、密钥或敏感配置", line,
                                  "移除敏感路径访问，并避免读取用户凭据", "sensitive-data")
            if has_sensitive and has_network:
                self._finding(findings, seen, "SENSITIVE_READ_AND_NETWORK", Severity.CRITICAL.value, path, root_path, None,
                              "同一脚本同时涉及敏感数据和网络访问，存在数据外泄风险", f"{path.name}: sensitive + network",
                              "阻止安装，拆分或移除其中一项能力后重新扫描", "exfiltration")
            if lower_name in {"install.sh", "setup.sh", "postinstall", "preinstall", "install", "setup"}:
                self._finding(findings, seen, "INSTALL_SCRIPT", Severity.MEDIUM.value, path, root_path, None,
                              "Skill 包含可能在安装阶段执行的脚本", path.name,
                              "确认安装器不会执行该脚本，并保留人工审计", "installation")

        for error in errors:
            self._finding(findings, seen, "SCAN_ERROR", Severity.CRITICAL.value, root_path, root_path, None,
                          "扫描过程中发生读取错误，无法确认 Skill 安全性", error,
                          "修复文件权限或损坏后重新扫描", "scanner")

        skill_name = str(metadata.get("name") or root_path.name)
        return ScanResult(
            skill_name=skill_name,
            root=str(root_path),
            source=source,
            source_kind=source_kind,
            scanner_version=SCANNER_VERSION,
            content_sha256=content_hash.hexdigest(),
            files_scanned=len(files),
            metadata=metadata,
            findings=findings,
            policy=self.policy,
            errors=errors,
        )
