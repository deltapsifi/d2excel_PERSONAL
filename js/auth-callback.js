/* =====================================================================
   OAuth redirect handler.
   Verifies the CSRF `state` matches what we stored, then hands the
   authorization `code` + PKCE `code_verifier` to the BACKEND, which
   performs the confidential token exchange. The browser never sees a
   client secret and never receives raw provider tokens in the URL.
   ===================================================================== */
(function () {
    "use strict";
    const TOKEN_EXCHANGE_ENDPOINT = "/api/auth/callback";

    const title = document.getElementById("cb-title");
    const msg = document.getElementById("cb-msg");
    function fail(text) {
        title.textContent = "Sign-in could not be completed";
        msg.textContent = text + " You can close this tab and try again.";
    }

    const params = new URLSearchParams(window.location.search);
    const code = params.get("code");
    const returnedState = params.get("state");
    const providerError = params.get("error");

    if (providerError) return fail("The provider reported: " + providerError + ".");
    if (!code || !returnedState) return fail("Missing authorization response.");

    const savedState = sessionStorage.getItem("oauth_state");
    const verifier = sessionStorage.getItem("oauth_verifier");
    const provider = sessionStorage.getItem("oauth_provider");
    const nonce = sessionStorage.getItem("oauth_nonce");

    // One-time use: clear immediately to prevent replay.
    ["oauth_state", "oauth_verifier", "oauth_provider", "oauth_nonce"].forEach((k) =>
        sessionStorage.removeItem(k)
    );

    // CSRF check — constant-ish comparison.
    if (!savedState || savedState !== returnedState) {
        return fail("Security check failed (state mismatch).");
    }

    fetch(TOKEN_EXCHANGE_ENDPOINT, {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code, provider, code_verifier: verifier, nonce }),
    })
        .then((r) => {
            if (!r.ok) throw new Error("HTTP " + r.status);
            return r.json().catch(() => ({}));
        })
        .then(() => {
            title.textContent = "You're signed in";
            msg.textContent = "Redirecting…";
            window.location.replace("index.html");
        })
        .catch(() => {
            fail("The backend token endpoint (/api/auth/callback) is not available in this static preview.");
        });
})();
