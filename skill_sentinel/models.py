from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Sequence


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


SEVERITY_ORDER = {
    Severity.INFO.value: 0,
    Severity.LOW.value: 1,
    Severity.MEDIUM.value: 2,
    Severity.HIGH.value: 3,
    Severity.CRITICAL.value: 4,
}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    file: str
    line: int | None
    message: str
    evidence: str
    recommendation: str
    category: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "message": self.message,
            "evidence": self.evidence,
            "recommendation": self.recommendation,
            "category": self.category,
        }


@dataclass(frozen=True)
class ScanPolicy:
    name: str = "strict-install"
    block_on: Sequence[str] = (
        Severity.CRITICAL.value,
        Severity.HIGH.value,
        Severity.MEDIUM.value,
    )

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "block_on": list(self.block_on)}


@dataclass
class ScanResult:
    skill_name: str
    root: str
    source: str
    source_kind: str
    scanner_version: str
    content_sha256: str
    files_scanned: int
    metadata: Dict[str, Any] = field(default_factory=dict)
    findings: List[Finding] = field(default_factory=list)
    policy: ScanPolicy = field(default_factory=ScanPolicy)
    errors: List[str] = field(default_factory=list)

    @property
    def max_severity(self) -> str:
        if not self.findings:
            return Severity.INFO.value
        return max(
            (finding.severity for finding in self.findings),
            key=lambda value: SEVERITY_ORDER.get(value, 99),
        )

    @property
    def decision(self) -> str:
        if self.errors:
            return "BLOCK"
        if any(finding.severity in self.policy.block_on for finding in self.findings):
            return "BLOCK"
        if self.findings:
            return "ALLOW_WITH_WARNING"
        return "ALLOW"

    @property
    def counts(self) -> Dict[str, int]:
        result = {severity: 0 for severity in SEVERITY_ORDER}
        for finding in self.findings:
            result[finding.severity] = result.get(finding.severity, 0) + 1
        return result

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": "1.0",
            "scanner_version": self.scanner_version,
            "skill": self.skill_name,
            "root": self.root,
            "source": self.source,
            "source_kind": self.source_kind,
            "content_sha256": self.content_sha256,
            "files_scanned": self.files_scanned,
            "metadata": self.metadata,
            "policy": self.policy.to_dict(),
            "risk_level": self.max_severity,
            "decision": self.decision,
            "counts": self.counts,
            "errors": self.errors,
            "findings": [finding.to_dict() for finding in self.findings],
        }
