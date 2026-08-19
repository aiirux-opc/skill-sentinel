"""Skill Sentinel: install-time security scanning for AI Skills."""

__version__ = "0.1.1"

from .models import Finding, ScanResult, ScanPolicy
from .scanner import SkillScanner

__all__ = ["Finding", "ScanResult", "ScanPolicy", "SkillScanner", "__version__"]
