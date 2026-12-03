# Security policy

## Reporting a vulnerability

agent-tool-guard is a safety control. Please report any way an agent tool call that should be blocked or sent for approval is allowed instead (a bypass), and any input that makes the hook crash in a way that disables it.

- **Please do not open a public issue for security problems.**
- Use GitHub's private reporting instead: **Security → Report a vulnerability** on this repository.
- Include what you did, what you expected, what happened, and the version or commit.

I will acknowledge a report within 7 days and aim to publish a fix or mitigation within 30 days, crediting you if you wish.

## Supported versions

Only the latest release on `main` is supported.

## Scope and limits

This is a small, single-maintainer project for self-hosted labs. It reduces risk; it does not replace OS-level isolation, least-privilege accounts, or network controls. Known limits are listed in the README.
