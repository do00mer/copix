# Publishing this project on GitHub

Suggested repository name: `vulnexa-ai`

Suggested description: `Local-first, evidence-driven AI-assisted web security assessment for explicitly authorized targets.`

Suggested topics: `cybersecurity`, `appsec`, `vulnerability-scanner`, `python`, `fastapi`, `security-testing`, `open-source`

## Publish with Git

Create a **public** empty repository named `vulnexa-ai` on GitHub. Do not initialize it with a README, license, or `.gitignore` because those files are already included here. Then run these commands from this project directory (replace `YOUR_GITHUB_USERNAME`):

```bash
git init
git add .
git commit -m "Prepare Vulnexa AI v3.0 for open source"
git branch -M main
git remote add origin https://github.com/YOUR_GITHUB_USERNAME/vulnexa-ai.git
git push -u origin main
```

After pushing, open **Settings → General → Features** and enable Issues and Discussions if desired. Under **Settings → Advanced Security → Private vulnerability reporting**, enable private reporting when available. Review the repository contents and CI results before tagging a release.

## Before making the repository public

- Confirm you have the right to publish every included source file and asset.
- Review the bundled CVE data and its upstream attribution/redistribution terms.
- Do not commit `.env`, API keys, credentials, scan databases, audit logs, or reports.
- Review all docs and benchmark claims; CI must pass on the supported platforms before claiming release readiness.
