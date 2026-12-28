# Penetration Test Report — Executive Summary Template

> Use this section for non-technical stakeholders. Keep it short, risk-focused, and free of exploit code.

## Engagement Overview

| Field | Detail |
| --- | --- |
| **Assessment type** | Web application / API penetration test (black-box / gray-box) |
| **Target & scope** | Explicit in-scope hosts, paths, and testing window |
| **Out of scope** | Third-party services, DoS/load testing, social engineering, production data access |
| **Rules of engagement** | Written authorization reference, emergency contact, stop conditions |
| **Testing dates** | YYYY-MM-DD to YYYY-MM-DD |
| **Methodology** | OWASP WSTG v4.2 / PTES / NIST SP 800-115 |

## Risk Summary

| Severity | Count | Meaning |
| --- | --- | --- |
| Critical | 0 | Immediate exploitation risk; remediate before release |
| High | 0 | Significant impact; remediate within days |
| Medium | 0 | Exploitable under specific conditions; schedule remediation |
| Low | 0 | Limited impact or requires unusual preconditions |
| Informational | 0 | Hardening recommendations |

## Findings Overview

| ID | Title | Severity | CVSS 3.1 | OWASP | Status |
| --- | --- | --- | --- | --- | --- |
| `APPSEC-001` | — | — | — | — | Open |

## Key Recommendations (Top 3)

1. **Highest-impact fix first** — e.g. enforce server-side authorization on every object access.
2. **Systemic fix** — e.g. adopt parameterized queries / an ORM-wide safe query policy.
3. **Process improvement** — e.g. add security regression tests to CI and run SAST/DAST pre-release.

## Scope Caveats

State clearly what was and was not tested (e.g. "No denial-of-service or destructive testing was performed; no production user data was accessed or exfiltrated.").

## Appendix

- Methodology and tooling (Burp Suite, OWASP ZAP, ffuf, sqlmap — authorized scope only)
- CVSS 3.1 scoring methodology
- Detailed technical findings (link to individual reports)
