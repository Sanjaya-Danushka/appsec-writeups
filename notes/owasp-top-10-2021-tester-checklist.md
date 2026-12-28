# OWASP Top 10 (2021) — Practical Tester Checklist

A quick reference for web and API assessments. Map every finding to CWE, CVSS 3.1, and the OWASP category, and **test only in-scope targets**.

| Category | What to test | Useful Burp / CLI workflow |
| --- | --- | --- |
| **A01 Broken Access Control** | IDOR on numeric/UUID IDs, horizontal & vertical privilege escalation, missing function-level checks, forced browsing, CORS misconfig, directory traversal | Compare responses between two accounts; **Autorize**, **AuthMatrix**; `ffuf` for hidden endpoints |
| **A02 Cryptographic Failures** | Weak TLS versions/ciphers, plaintext sensitive data in transit or storage, weak hashes (MD5/SHA1 for passwords), predictable tokens, exposed secrets in JS bundles | `testssl.sh`, `sslyze`, inspect browser devtools network + JS source, `trufflehog` on authorized repos |
| **A03 Injection** | SQLi (error/UNION/blind/time), NoSQLi, OS command injection, LDAP/XPath injection, XSS (reflected/stored/DOM), template injection (SSTI), header/CRLF injection | **Repeater**, **Scanner**, `sqlmap` (scope-limited, minimal proof), `ffuf` for parameters, `commix` in labs |
| **A04 Insecure Design** | Business logic abuse (negative price, coupon reuse, race conditions/double-spend, workflow bypass, mass assignment) | Manually map state machines; **Turbo Intruder** for controlled race-condition tests in lab/staging |
| **A05 Security Misconfiguration** | Default credentials, verbose error stacks, directory listing, unnecessary HTTP methods (`PUT`/`TRACE`), missing security headers (CSP, HSTS, X-Content-Type-Options), exposed admin panels/debug endpoints | `nikto -Tuning -6` (exclude DoS tests), `ffuf` subdir discovery, securityheaders.com equivalent locally, check `/robots.txt`, `/actuator`, `/.env` |
| **A06 Vulnerable & Outdated Components** | Known CVEs in frameworks, plugins, JS libraries, and container base images | `trivy`, `npm audit`, `pip-audit`, **Retire.js**; verify against NVD / OSV |
| **A07 Identification & Auth Failures** | Credential stuffing protection, MFA bypass/reset flaws, weak JWT signing, session fixation, predictable password-reset tokens, brute-force lockouts | **Intruder** with sensible rate limits (mind account lockouts), `hashcat -m 16500` for captured lab JWTs, `jwt_tool` |
| **A08 Software & Data Integrity Failures** | Unsigned updates/webhooks, insecure deserialization, CI/CD artifact tampering, dependency confusion | Inspect webhook signature validation (`HMAC`), deserialization gadgets in lab, review CI workflow permissions |
| **A09 Security Logging & Monitoring Failures** | Missing audit logs for auth/payments/admin actions, logs containing secrets, no rate-limit alerting, unmonitored error spikes | Check SIEM coverage (Wazuh/Splunk/Elastic), verify detection rules catch test attempts |
| **A10 Server-Side Request Forgery (SSRF)** | User-controlled URLs fetched by the server, cloud metadata (`169.254.169.254`), internal admin endpoints, DNS rebinding, blind SSRF via out-of-band interaction | **Collaborator**, `ffuf` on URL parameters, allowlist-based egress controls |

## Engagement habits that separate professional reports from noise

- **Define scope & rules of engagement first** — written authorization, testing window, stop conditions, emergency contact.
- **Avoid DoS and destructive payloads** on production; check `nikto` tuning flags and disable aggressive sqlmap risks by default (`--risk=1`).
- **Minimize evidence exposure** — prove `database()` or a single benign row instead of dumping password tables or PII.
- **Every finding needs a reproducible request, CVSS 3.1 vector, CWE, business impact, and a concrete fix** (code/config, not "sanitize input").
- **Retest** fixes before closing a finding.
