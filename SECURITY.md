# Security policy

Skill Sentinel is an install-time static scanner. It does not execute candidate Skill code.

## Scope

- Skill directories, Git sources, and ZIP packages containing `SKILL.md`.
- Findings in the scanner and installer itself.
- False negatives or bypasses in the deterministic rules.

MCP servers, plugins, agents, tools, and runtime behavior are out of scope for this project.

## Reporting

Do not include secrets, tokens, cookies, private URLs, or unpublished Skill contents in an issue. Use GitHub's private vulnerability reporting when available, or open a minimal issue describing the rule and a safe reproduction.

## Important limitation

Static scanning cannot prove a Skill is safe. A clean report means that the configured rules found no blocking evidence at the scanned version; it is not a guarantee of benign behavior.
