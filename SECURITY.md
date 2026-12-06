# Security Policy

## Supported version

Security reports are currently accepted for the latest public repository version.

## Reporting a vulnerability

Please do not publish exploit details, credentials, target URLs, scan artifacts, or proof-of-concept payloads in public issues. Use GitHub's **Report a vulnerability** / private vulnerability reporting feature for this repository. If private reporting is unavailable, contact the maintainers through a private channel listed on the GitHub profile.

Include the affected version/commit, impact, prerequisites, and a minimal reproduction against a system you own or are authorized to test. Allow maintainers reasonable time to investigate and coordinate a fix before public disclosure.

## Safe use

Vulnexa AI is intended only for systems the operator owns or has explicit written permission to assess. Keep the application bound to localhost unless it is protected by appropriate authentication and network controls. Never commit `.env`, API keys, credentials, scan databases, audit logs, or reports containing sensitive data.
