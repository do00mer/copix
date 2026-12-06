# Sentinel AI v0.2

A conservative, local-first assistant for **authorized** bug bounty work.

## What changed from v0.1
- Strict exact-host allowlist; wildcard entries and IP literals are rejected.
- Rejects URL credentials, unsupported schemes, and non-standard ports.
- DNS resolution is checked; non-global IP results are blocked.
- HTTP redirects are recorded but never followed.
- Requests use explicit timeouts, TLS verification, and do not inherit shell proxy settings.
- Added cookie-attribute observations and clearer confidence labels.
- Added optional local Ollama analysis with a defensive system prompt and a rule-based fallback.
- Added tests for scope enforcement and URL parsing.
- Markdown and JSON evidence exports.

## Setup on Windows PowerShell
```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Edit `scope.json`: replace the sample hostnames with exact hostnames that the specific program lists as in-scope. Do not assume ownership or authorization from the placeholder.

Run:
```powershell
streamlit run app.py
```

Run tests:
```powershell
pytest -q
```

## Optional local AI
Install Ollama and pull a model that fits your computer:
```powershell
ollama pull qwen2.5:3b
$env:OLLAMA_MODEL = "qwen2.5:3b"
streamlit run app.py
```
The default endpoint is `http://127.0.0.1:11434`. Override with `OLLAMA_URL` if needed. Without a model configured or if Ollama is unavailable, Sentinel uses its local rule-based analyst.

## Important limitations
This is a passive starter, not a professional-grade vulnerability scanner and not a substitute for manual testing. It does not crawl, enumerate subdomains, scan ports, fuzz inputs, test authentication/authorization, or exploit vulnerabilities. A missing header or exposed server banner is not automatically a vulnerability. Verify evidence and impact manually and follow the program's current policy.

## References
- OWASP Web Security Testing Guide: https://owasp.org/www-project-web-security-testing-guide/
- HackerOne disclosure guidelines: https://www.hackerone.com/terms/disclosure-guidelines
- Python Requests quickstart (timeouts): https://docs.python-requests.org/en/latest/user/quickstart/
- Python Requests API (TLS verification and redirects): https://docs.python-requests.org/en/latest/api/
- Ollama API: https://github.com/ollama/ollama/blob/main/docs/api.md
- Streamlit app testing: https://docs.streamlit.io/develop/concepts/app-testing
