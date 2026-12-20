# Security Policy

Security is central to Baoan. We appreciate responsible disclosure of any potential vulnerabilities.

## Supported Versions

Security fixes are applied to the latest minor release on the `main` branch.

| Version | Supported |
| :--- | :--- |
| Latest release (`0.x`) | Yes |
| Older releases | Please upgrade to the latest release |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, report vulnerabilities confidentially via **GitHub Private Vulnerability Reporting**:

1. Open a private security advisory under the repository's **Security → Advisories → Report a vulnerability** tab (or directly at [Report a vulnerability](https://github.com/dev-creations/baoan.io/security/advisories/new)).
2. Please include:
   - A clear description of the vulnerability and its potential impact
   - Steps to reproduce or a minimal proof of concept
   - Affected versions / configuration (e.g. `subprocess`, `sidecar`, or `kubernetes` sandbox mode)

We will acknowledge receipt within **48 hours** and coordinate a fix and disclosure timeline with you.

## Security Architecture

For details on Baoan's encryption model, RBAC, SSRF protections, Agent Vault proxy isolation, and Radar scanning sandboxes, see:

- [Security Architecture & RBAC](docs/security.md)
- [Sandboxes (VPS / Docker / gVisor & Kubernetes)](docs/sandboxes.md)
