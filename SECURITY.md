# D2EXCEL — Security review & fixes

This document lists the vulnerabilities and weaknesses found in the original
site and what was done about each. Items marked **(needs server)** cannot be
fully enforced from a static/GitHub-Pages deployment and require HTTP response
headers or a backend — those are called out explicitly.

## Vulnerabilities found & fixed

1. **HTML injection / unsafe component loading (`js/main.js`)**
   The original `loadComponent(id, file)` fetched an arbitrary `file` argument
   and wrote it straight into the DOM with `innerHTML`. If that path ever came
   from user/URL input it was a DOM-XSS / path-traversal vector.
   *Fix:* the loader now accepts only an `id` resolved against a frozen
   allow-list (`ALLOWED_COMPONENTS`), checks `response.ok`, and fetches
   `same-origin`. `innerHTML` still cannot execute injected `<script>`, and the
   source is now guaranteed to be a known local partial.

2. **No Content Security Policy**
   No CSP existed, so any injected markup could load scripts/styles from
   anywhere.
   *Fix:* a restrictive CSP `<meta>` was added to every page: `default-src
   'self'`, `object-src 'none'`, `base-uri 'self'`, scripts/`connect` limited to
   `'self'`, styles/fonts limited to Google Fonts, frames limited to Google Maps,
   and `form-action` limited to self + the two OAuth providers. **(needs server
   for `frame-ancestors`)** — see item 7.

3. **Reverse-tabnabbing on `target="_blank"` links**
   External map links opened new tabs; a `rel="noreferrer"` was present on some
   but not consistently guaranteed to include `noopener`.
   *Fix:* all external links now use `rel="noopener noreferrer"`.

4. **Referrer leakage**
   Full URLs were sent as `Referer` to third parties (Maps, Fonts).
   *Fix:* `<meta name="referrer" content="strict-origin-when-cross-origin">` on
   every page.

5. **Authentication built without CSRF / replay / secret-handling protections**
   The new login was required to support SSO. Implementing OAuth naively in the
   browser (implicit flow, client secret in JS, no `state`) would be insecure.
   *Fix (in `js/auth.js` + `js/auth-callback.js`):*
   - **OAuth 2.0 Authorization Code + PKCE (RFC 7636)** — no client secret ever
     lives in the browser; the confidential code→token exchange happens on the
     backend (`/api/auth/callback`).
   - **`state`** random per request → CSRF protection, verified on return.
   - **`nonce`** random per request → OpenID replay protection.
   - **`code_verifier`** stored in `sessionStorage` only for the round-trip and
     deleted immediately on return (one-time use, prevents replay).
   - Passwords are never logged, never stored client-side, and never placed in a
     URL; credentials post as JSON over `same-origin` fetch.

6. **No input validation on auth forms**
   *Fix:* client-side validation (email format, length, password strength,
   confirm-match, terms acceptance) as defense-in-depth, plus `maxlength`,
   `autocomplete`, and correct `type` attributes. This is **not** a substitute
   for server-side validation, which is still required.

## Hardening that requires server headers (static hosting can't do these)

7. **Clickjacking** — `frame-ancestors 'none'` in a `<meta>` CSP is ignored by
   browsers (confirmed in console). Serve these **HTTP response headers**:
   ```
   Content-Security-Policy: <same policy as the meta tag>
   X-Frame-Options: DENY
   X-Content-Type-Options: nosniff
   Referrer-Policy: strict-origin-when-cross-origin
   Strict-Transport-Security: max-age=63072000; includeSubDomains; preload
   Permissions-Policy: geolocation=(), microphone=(), camera=()
   ```
   (On GitHub Pages you cannot set these; put the site behind Cloudflare or a
   host that allows custom headers.)

8. **Backend responsibilities to complete the auth**
   - Token exchange endpoint `/api/auth/callback` holding the OAuth client
     secret; verify `state`, `nonce`, and `id_token` signature/`aud`/`iss`.
   - `/api/auth/login`, `/api/auth/register`, `/api/auth/forgot` with server-side
     validation, password hashing (Argon2/bcrypt), rate limiting / lockout, and
     account-enumeration-safe responses.
   - Set session cookies as `HttpOnly; Secure; SameSite=Lax`; do **not** store
     tokens in `localStorage`.

## Notes
- `crypto.getRandomValues` / `crypto.subtle` require a **secure context**
  (HTTPS or localhost). The site's CNAME (`d2excel.com`) over HTTPS satisfies this.
- Replace the placeholder client IDs/endpoints in `js/auth.js` before enabling SSO.
- Replace `assets/images/handshake.svg` with a licensed handshake photo
  (keep the same filename or update the URL in `css/enhanced.css`).
