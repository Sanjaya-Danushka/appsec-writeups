# Web & API Security Writeups

Structured penetration testing reports and vulnerability analyses from **intentional lab environments** — DVWA, OWASP Juice Shop, WebGoat, and PortSwigger Web Security Academy. Each finding follows a consistent, client-ready format: CVSS 3.1 vector, CWE & OWASP mapping, reproduction steps, safe proof of impact, and actionable remediation with code examples.

> **Scope & ethics:** Every target here is a deliberately vulnerable local lab running on `localhost` / an isolated virtual network. Never apply these techniques to systems you do not own or have explicit written permission to test. For real bug bounty programs, follow their disclosure policy and avoid destructive payloads, PII dumping, or denial-of-service testing.

## Local lab setup

```bash
# DVWA (default login admin / password; then visit /setup.php → "Create / Reset Database")
docker run --rm -d --name dvwa -p 8080:80 vulnerables/web-dvwa

# OWASP Juice Shop
docker run --rm -d --name juice-shop -p 3000:3000 bkimminich/juice-shop
```

Prefer understanding the vulnerability source before firing payloads — DVWA includes `/vulnerabilities/<name>/source/{low,medium,high}.php` so you can verify exactly why each difficulty level succeeds or blocks input.

## Report index

| ID | Target | Vulnerability | Severity | CVSS 3.1 | CWE | OWASP 2021 |
| --- | --- | --- | --- | --- | --- | --- |
| `APPSEC-001` | DVWA | SQL Injection (union / auth bypass) | High | 8.8 | CWE-89 | A03 Injection |
| `APPSEC-002` | DVWA | Reflected & Stored XSS | Medium / High | 6.1 / 8.0 | CWE-79 | A03 Injection |
| `APPSEC-003` | OWASP Juice Shop | Broken Access Control / IDOR (Basket Access) | Medium | 6.5 | CWE-639 | A01 Broken Access Control |
| `APPSEC-004` | OWASP Juice Shop | JWT Weak Signing Key / Signature Verification | Critical | 9.1 | CWE-347 / CWE-327 | A07 Identification & Auth Failures |

## Methodology

Assessment workflow follows [OWASP Web Security Testing Guide (WSTG)](https://owasp.org/www-project-web-security-testing-guide/) and [PTES](http://www.pentest-standard.org/):

1. **Recon & mapping** — endpoints, parameters, HTTP methods, authentication flows, API schemas.
2. **Authorization testing** — horizontal/vertical access control, IDOR, missing function-level checks.
3. **Input validation & injection** — SQLi, XSS, command injection, SSRF, path traversal.
4. **Authentication / session testing** — JWT validation, password policy, MFA, session fixation, CSRF.
5. **Business logic** — race conditions, negative quantities, price tampering, workflow bypasses.
6. **Reporting** — reproducible evidence, CVSS 3.1, risk-based remediation, retest checklist.

See [OWASP Top 10 tester checklist](notes/owasp-top-10-2021-tester-checklist.md) and the [templates](templates/) for reusable report structures.

## License

MIT — see [LICENSE](LICENSE). Writeups are shared for education and defensive improvement.
