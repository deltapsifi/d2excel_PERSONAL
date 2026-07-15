/* =====================================================================
   D2EXCEL - Authentication module
   - Login / Register modal (accessible, focus-trapped)
   - Client-side validation (defense-in-depth, NOT a substitute for
     server-side validation)
   - Single Sign-On via OAuth 2.0 Authorization Code + PKCE (RFC 7636)
     for Google and Apple, plus classic email/password.

   SECURITY MODEL (read before deploying):
   -----------------------------------------------------------------
   * This file NEVER contains a client secret. Public browser clients
     use PKCE; the token exchange (code -> tokens) MUST happen on your
     backend at TOKEN_EXCHANGE_ENDPOINT, which holds any secret.
   * A random `state` (CSRF protection) and `nonce` (OpenID replay
     protection) are generated per request and verified on return.
   * `code_verifier` is kept in sessionStorage only until the redirect
     completes, then deleted.
   * Email/password submit posts to AUTH_API over HTTPS; passwords are
     never logged, never stored client-side, and never placed in a URL.
   * Replace the placeholder CLIENT_IDs / endpoints below with your own.
   ===================================================================== */

(function () {
    "use strict";

    /* ---- CONFIG: replace placeholders with real values ---- */
    const AUTH_CONFIG = {
        // Your backend endpoints (same-origin recommended):
        AUTH_API: "/api/auth",                       // POST /login , /register
        TOKEN_EXCHANGE_ENDPOINT: "/api/auth/callback", // backend does code->token
        REDIRECT_URI: window.location.origin + "/auth-callback.html",

        providers: {
            google: {
                clientId: "YOUR_GOOGLE_CLIENT_ID.apps.googleusercontent.com",
                authEndpoint: "https://accounts.google.com/o/oauth2/v2/auth",
                scope: "openid email profile",
            },
            apple: {
                clientId: "YOUR_APPLE_SERVICES_ID",
                authEndpoint: "https://appleid.apple.com/auth/authorize",
                scope: "name email",
                extra: { response_mode: "form_post" }, // Apple requirement
            },
        },
    };

    /* ---- small crypto helpers for PKCE ---- */
    function randomString(bytes = 32) {
        const arr = new Uint8Array(bytes);
        crypto.getRandomValues(arr);
        return base64url(arr);
    }
    function base64url(buffer) {
        const bytes = buffer instanceof ArrayBuffer ? new Uint8Array(buffer) : buffer;
        let str = "";
        bytes.forEach((b) => (str += String.fromCharCode(b)));
        return btoa(str).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    }
    async function sha256(text) {
        const data = new TextEncoder().encode(text);
        return crypto.subtle.digest("SHA-256", data);
    }

    /* ---- OAuth start (PKCE) ---- */
    async function startOAuth(providerKey) {
        const p = AUTH_CONFIG.providers[providerKey];
        if (!p) return;

        const state = randomString(16);
        const nonce = randomString(16);
        const codeVerifier = randomString(32);
        const codeChallenge = base64url(await sha256(codeVerifier));

        // Kept only until the redirect round-trip completes; verified on return.
        sessionStorage.setItem("oauth_state", state);
        sessionStorage.setItem("oauth_nonce", nonce);
        sessionStorage.setItem("oauth_verifier", codeVerifier);
        sessionStorage.setItem("oauth_provider", providerKey);

        const params = new URLSearchParams({
            response_type: "code",
            client_id: p.clientId,
            redirect_uri: AUTH_CONFIG.REDIRECT_URI,
            scope: p.scope,
            state: state,
            nonce: nonce,
            code_challenge: codeChallenge,
            code_challenge_method: "S256",
            ...(p.extra || {}),
        });

        // If placeholders weren't replaced, don't leak a broken redirect—warn instead.
        if (p.clientId.startsWith("YOUR_")) {
            setStatus(
                `SSO scaffold ready. Set a real ${providerKey} client ID in js/auth.js to enable the redirect.`,
                "err"
            );
            return;
        }
        window.location.assign(`${p.authEndpoint}?${params.toString()}`);
    }

    /* ---- validation ---- */
    const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

    function setFieldError(input, msg) {
        const box = document.querySelector(`[data-error-for="${input.id}"]`);
        if (box) box.textContent = msg || "";
        input.classList.toggle("invalid", Boolean(msg));
        input.setAttribute("aria-invalid", msg ? "true" : "false");
    }
    function passwordScore(pw) {
        let s = 0;
        if (pw.length >= 8) s++;
        if (/[A-Z]/.test(pw) && /[a-z]/.test(pw)) s++;
        if (/\d/.test(pw)) s++;
        if (/[^A-Za-z0-9]/.test(pw)) s++;
        return Math.min(s, 3); // 0..3
    }

    function validateLogin(form) {
        let ok = true;
        const email = form.email, pw = form.password;
        if (!EMAIL_RE.test(email.value.trim())) { setFieldError(email, "Enter a valid email."); ok = false; }
        else setFieldError(email, "");
        if (pw.value.length < 8) { setFieldError(pw, "Password must be at least 8 characters."); ok = false; }
        else setFieldError(pw, "");
        return ok;
    }
    function validateRegister(form) {
        let ok = true;
        const { name, email, password, confirm, terms } = form;
        if (name.value.trim().length < 2) { setFieldError(name, "Please enter your name."); ok = false; } else setFieldError(name, "");
        if (!EMAIL_RE.test(email.value.trim())) { setFieldError(email, "Enter a valid email."); ok = false; } else setFieldError(email, "");
        if (passwordScore(password.value) < 2 || password.value.length < 8) {
            setFieldError(password, "Use 8+ chars with upper/lowercase and a number."); ok = false;
        } else setFieldError(password, "");
        if (confirm.value !== password.value) { setFieldError(confirm, "Passwords do not match."); ok = false; } else setFieldError(confirm, "");
        if (!terms.checked) { setStatus("Please accept the Terms to continue.", "err"); ok = false; }
        return ok;
    }

    /* ---- submit to backend (email/password) ---- */
    async function submitCredentials(path, payload) {
        // NOTE: requires a backend. Fails gracefully in this static preview.
        try {
            const res = await fetch(AUTH_CONFIG.AUTH_API + path, {
                method: "POST",
                credentials: "same-origin",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(payload),
            });
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            return await res.json().catch(() => ({}));
        } catch (err) {
            throw err;
        }
    }

    /* ---- modal plumbing ---- */
    let lastFocused = null;
    let currentAudience = "";   // Student | Counselor | Parent | School

    function setStatus(msg, kind) {
        const el = document.getElementById("auth-status");
        if (!el) return;
        el.textContent = msg || "";
        el.className = "auth-status" + (kind ? " " + kind : "");
    }

    function switchTab(tab) {
        const isLogin = tab === "login";
        const who = currentAudience ? currentAudience + " " : "";
        document.querySelectorAll(".auth-tab").forEach((t) => {
            const active = t.dataset.authTab === tab;
            t.classList.toggle("is-active", active);
            t.setAttribute("aria-selected", String(active));
        });
        document.getElementById("login-form").hidden = !isLogin;
        document.getElementById("register-form").hidden = isLogin;
        document.getElementById("auth-title").textContent = isLogin
            ? "Welcome back"
            : `Create your ${who}account`;
        document.getElementById("auth-lead").textContent = isLogin
            ? `Sign in to your D2EXCEL ${who}account.`
            : `Join D2EXCEL as a ${currentAudience || "member"} to access your portal.`;
        setStatus("");
    }

    function openModal(tab, audience) {
        const overlay = document.getElementById("auth-overlay");
        if (!overlay) return;
        currentAudience = audience || "";
        lastFocused = document.activeElement;
        overlay.hidden = false;
        requestAnimationFrame(() => overlay.classList.add("is-open"));
        switchTab(tab || "login");
        document.body.style.overflow = "hidden";
        const first = overlay.querySelector("input, button");
        if (first) first.focus();
        document.addEventListener("keydown", onKeydown);
    }
    function closeModal() {
        const overlay = document.getElementById("auth-overlay");
        if (!overlay) return;
        overlay.classList.remove("is-open");
        document.body.style.overflow = "";
        document.removeEventListener("keydown", onKeydown);
        setTimeout(() => { overlay.hidden = true; }, 320);
        if (lastFocused) lastFocused.focus();
    }
    function onKeydown(e) {
        if (e.key === "Escape") return closeModal();
        if (e.key !== "Tab") return;
        // focus trap
        const modal = document.querySelector(".auth-modal");
        const focusables = modal.querySelectorAll(
            'a[href], button:not([disabled]), input:not([hidden]), [tabindex]:not([tabindex="-1"])'
        );
        const list = Array.from(focusables).filter((el) => el.offsetParent !== null);
        if (!list.length) return;
        const first = list[0], last = list[list.length - 1];
        if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
        else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    }

    /* ---- public init (called from main.js after navbar loads) ---- */
    window.initAuth = function initAuth() {
        const overlay = document.getElementById("auth-overlay");
        if (!overlay) return;

        // open triggers (Student dropdown buttons)
        document.querySelectorAll("[data-auth-open]").forEach((btn) =>
            btn.addEventListener("click", () => openModal(btn.dataset.authOpen, btn.dataset.audience))
        );
        overlay.querySelectorAll("[data-auth-close]").forEach((b) => b.addEventListener("click", closeModal));
        overlay.addEventListener("click", (e) => { if (e.target === overlay) closeModal(); });
        document.querySelectorAll(".auth-tab").forEach((t) =>
            t.addEventListener("click", () => switchTab(t.dataset.authTab))
        );

        // SSO
        overlay.querySelectorAll("[data-oauth]").forEach((b) =>
            b.addEventListener("click", () => startOAuth(b.dataset.oauth))
        );

        // password strength meter
        const regPw = document.getElementById("reg-password");
        const meter = overlay.querySelector(".pw-meter");
        if (regPw && meter) {
            regPw.addEventListener("input", () => {
                const score = passwordScore(regPw.value);
                meter.className = "pw-meter " + (regPw.value ? ["weak", "weak", "medium", "strong"][score] : "");
            });
        }

        // login submit
        const loginForm = document.getElementById("login-form");
        loginForm.addEventListener("submit", async (e) => {
            e.preventDefault();
            if (!validateLogin(loginForm)) return;
            setStatus("Signing in…");
            try {
                await submitCredentials("/login", {
                    email: loginForm.email.value.trim(),
                    password: loginForm.password.value,
                    remember: loginForm.remember.checked,
                });
                setStatus("Signed in successfully.", "ok");
            } catch {
                setStatus("Login endpoint not available in this preview. Connect a backend at /api/auth/login.", "err");
            }
        });

        // register submit
        const regForm = document.getElementById("register-form");
        regForm.addEventListener("submit", async (e) => {
            e.preventDefault();
            if (!validateRegister(regForm)) return;
            setStatus("Creating your account…");
            try {
                await submitCredentials("/register", {
                    name: regForm.name.value.trim(),
                    email: regForm.email.value.trim(),
                    password: regForm.password.value,
                });
                setStatus("Account created. You can now sign in.", "ok");
            } catch {
                setStatus("Register endpoint not available in this preview. Connect a backend at /api/auth/register.", "err");
            }
        });

        const forgot = overlay.querySelector("[data-auth-forgot]");
        if (forgot) forgot.addEventListener("click", (e) => {
            e.preventDefault();
            setStatus("Password reset requires a backend endpoint (/api/auth/forgot).", "err");
        });
    };
})();
