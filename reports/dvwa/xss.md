# APPSEC-002 — Reflected & Stored Cross-Site Scripting in DVWA

| Field | Value |
| --- | --- |
| **Severity** | Medium (Reflected) / High (Stored) |
| **CVSS 3.1** | `6.1` — `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` (Reflected)<br>`8.0` — `CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:N` (Stored, illustrative for an admin-facing page) |
| **CWE** | CWE-79: Improper Neutralization of Input During Web Page Generation |
| **OWASP 2021** | A03:2021 Injection |
| **Target** | `http://localhost:8080/vulnerabilities/xss_r/` and `/vulnerabilities/xss_s/` (DVWA, Low) |
| **Auth** | None for reflected (login required to reach page); Low-privileged user for stored guestbook |
| **Status** | Lab verified |

## Summary

Both the Reflected XSS (`name` query parameter) and Stored XSS (guestbook `txtName` / `mtxMessage` fields) pages insert user-controlled data into HTML without output encoding. The browser interprets injected markup as executable script in the victim's session context. Stored XSS is more severe because the payload persists in the database and executes for every visitor, including administrators.

## Root Cause

Unsafe echo of untrusted input into the HTML response body:

```php
// Reflected XSS (Low)
echo '<pre>Hello ' . $_GET['name'] . '</pre>';

// Stored XSS (Low) — values read from the database and printed unescaped
echo '<div class="comment">' . $row['comment'] . '</div>';
```

Because `:` / `<` / `"` are not HTML-encoded, `<script>` tags are parsed as active content.

## Reproduction — Reflected XSS

1. Set DVWA Security to `Low` and open **XSS (Reflected)**.
2. Submit the harmless proof-of-concept payload in the `name` field:

```text
<script>alert(document.domain)</script>
```

3. The browser displays an alert with `localhost`, confirming script execution in the origin of the application.
4. Equivalent direct URL: `http://localhost:8080/vulnerabilities/xss_r/?name=%3Cscript%3Ealert(document.domain)%3C%2Fscript%3E`

## Reproduction — Stored XSS

1. Set Security to `Low`, open **XSS (Stored)**, and submit `<script>alert(document.domain)</script>` in the guestbook name/message fields.
2. Reload the page or open it as another user (e.g. admin): the alert fires automatically, demonstrating persistent execution without user-supplied input in the URL.

## Proof of Impact (ethical boundary)

In a real application, script running in a victim's origin can read non-`HttpOnly` cookies, issue authenticated requests on behalf of the victim, manipulate the DOM, or exfiltrate sensitive page content. **Do not** craft credential-stealing payloads in real engagements — demonstrate impact with a benign `alert(document.domain)` or a self-contained marker, document the theoretical impact, and stop.

## Remediation

### Context-aware output encoding

Encode on output, for the exact HTML context (body, attribute, JavaScript, URL, CSS):

```php
echo '<pre>Hello ' . htmlspecialchars($name, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . '</pre>';
```

For JavaScript contexts, use `json_encode($value, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT)` rather than manual escaping. Modern frameworks (React, Angular, Vue, Jinja, Twig with autoescaping) encode by default — avoid bypasses like `dangerouslySetInnerHTML`, `v-html`, `innerHTML`, or `|raw`.

### Defense in depth

- Set a restrictive Content Security Policy:

```http
Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'
```

- Set session cookies with `HttpOnly; Secure; SameSite=Lax` (`HttpOnly` prevents `document.cookie` theft, though it does not stop authenticated actions).
- For rich-text inputs, sanitize with a well-maintained allowlist library (e.g. DOMPurify) on the server or before render.
- Add XSS regression tests with payloads covering `<script>`, event handlers (`onerror=`), `javascript:` URIs, and HTML entity bypasses.

## References

- [OWASP XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- [CWE-79](https://cwe.mitre.org/data/definitions/79.html)
- [PortSwigger Web Security Academy: XSS](https://portswigger.net/web-security/cross-site-scripting)
