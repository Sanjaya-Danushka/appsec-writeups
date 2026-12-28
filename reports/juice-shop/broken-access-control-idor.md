# APPSEC-003 — Insecure Direct Object Reference (Basket Access) in OWASP Juice Shop

| Field | Value |
| --- | --- |
| **Severity** | Medium |
| **CVSS 3.1** | `6.5` — `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` (read-only disclosure; `8.1` if unauthorized modification is also possible) |
| **CWE** | CWE-639: Authorization Bypass Through User-Controlled Key |
| **OWASP 2021** | A01:2021 Broken Access Control |
| **Target** | `http://localhost:3000/rest/basket/{id}` (OWASP Juice Shop, local lab) |
| **Auth** | Low-privileged registered user |
| **Status** | Lab verified |

## Summary

The REST endpoint that retrieves a shopping basket trusts a client-supplied numeric basket ID without verifying that the authenticated user owns that basket. By incrementing the ID in the URL, a logged-in user can read another user's cart contents (Juice Shop's "Basket Access" challenge category).

## Root Cause

The handler looks up the basket solely by its primary key:

```js
// Vulnerable pattern (conceptual)
const basket = await Basket.findByPk(req.params.id);
res.json(basket);
```

Authentication confirms *who* the caller is, but **authorization** never checks whether that caller is allowed to access *this specific object*.

## Reproduction

1. Start Juice Shop locally: `docker run --rm -d --name juice-shop -p 3000:3000 bkimminich/juice-shop`.
2. Register two accounts in the local lab (`userA` and `userB`), add a distinct product to `userB`'s basket, and note `userB`'s basket ID from their own `/rest/basket/` response (or another legitimate identifier visible in your lab).
3. Log in as `userA` and capture your JWT from `localStorage.token` (or Burp Suite's proxy history).
4. Request a basket ID belonging to `userB` using **your own** token:

```http
GET /rest/basket/<userB-basket-id> HTTP/1.1
Host: localhost:3000
Authorization: Bearer <userA-jwt>
```

5. Observe HTTP `200 OK` with `userB`'s basket data, confirming the missing ownership check.

> Note: Juice Shop versions evolve their endpoints and challenge logic; verify the exact route and response shape against your local instance's source before writing up a finding. Never test this against a real e-commerce site without written authorization.

## Proof of Impact

- Cross-user disclosure of cart contents, which can reveal purchase intent or personal preferences.
- If sibling write endpoints (add/remove/modify basket items) share the same missing authorization check, the impact escalates to unauthorized data modification (`I:H`).
- Exposed sequential integer IDs make enumeration trivial (`id = 1, 2, 3, ...`).

## Remediation

### Primary fix — enforce object ownership server-side

```js
// Sequelize example: scope the query to the authenticated user
const basket = await Basket.findOne({
  where: { id: Number(req.params.id), UserId: req.user.id }
});
if (!basket) {
  return res.status(404).json({ error: 'Basket not found' });
}
return res.json(basket);
```

Returning `404` (instead of `403`) for unauthorized IDs avoids leaking whether an object exists.

### Defense in depth

- Centralize authorization checks in middleware/policy layer (deny by default) rather than relying on each handler to remember.
- Use opaque, unpredictable identifiers (UUIDv4) as an additional hurdle — **never** as a replacement for authorization.
- Use Burp Suite's **Autorize** extension, integration tests with two test accounts, and API contract tests to catch IDOR regressions in CI.

## References

- [OWASP Broken Access Control Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Broken_Access_Control.html)
- [OWASP Insecure Direct Object Reference Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html)
- [CWE-639](https://cwe.mitre.org/data/definitions/639.html)
