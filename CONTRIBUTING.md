# Contributing to Vulnexa AI

Thanks for helping improve Vulnexa AI. Contributions should preserve the project's safety-first, evidence-driven design.

## Before opening a pull request

1. Open an issue describing the bug or proposed change. For vulnerabilities in Vulnexa AI itself, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.
2. Keep scanning strictly within explicitly authorized scope. Do not add brute force, credential theft, destructive exploitation, persistence, denial-of-service, or scope-bypass behavior.
3. Add or update tests for every behavior change, including negative/clean-control cases.
4. Run `python -m pytest -q` and document any tests you could not run.
5. Update relevant docs, limitations, and release notes.

## Pull request checklist

- [ ] The change has a clear, narrow purpose.
- [ ] Tests cover expected and adverse cases.
- [ ] No secrets, credentials, private target data, or generated scan data are committed.
- [ ] Scope enforcement, request budgets, rate limits, and auditability remain intact.
- [ ] Documentation reflects the actual implementation.

By contributing, you agree that your contributions are provided under the repository's MIT License.
