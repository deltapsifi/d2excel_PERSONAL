/* =====================================================================
   D2EXCEL - core UI: component loading, nav, dropdowns
   Security notes:
   - loadComponent only accepts a hard-coded allow-list of same-origin
     partials (never a user/URL-supplied path) to prevent path traversal
     / HTML injection via fetch+innerHTML.
   ===================================================================== */

const ALLOWED_COMPONENTS = Object.freeze({
    navbar: "components/navbar.html",
    footer: "components/footer.html",
});

document.addEventListener("DOMContentLoaded", async () => {
    await loadComponent("navbar");
    await loadComponent("footer");

    initActiveLink();
    initMobileMenu();
    initDropdowns();

    // auth.js exposes initAuth(); call it once the navbar (with the modal) exists.
    if (typeof window.initAuth === "function") {
        window.initAuth();
    }
});

async function loadComponent(id) {
    const target = document.getElementById(id);
    if (!target) return;

    const file = ALLOWED_COMPONENTS[id];
    if (!file) {
        console.error(`Refusing to load unknown component "${id}"`);
        return;
    }

    try {
        const response = await fetch(file, { credentials: "same-origin" });
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        // Same-origin static partial. innerHTML will not execute <script>.
        target.innerHTML = await response.text();
    } catch (error) {
        console.error(`Unable to load ${file}`, error);
    }
}

function initActiveLink() {
    const currentPage = window.location.pathname.split("/").pop() || "index.html";
    document.querySelectorAll(".nav-links a").forEach((link) => {
        if (link.getAttribute("href") === currentPage) {
            link.classList.add("active");
        }
    });
}

function initMobileMenu() {
    const toggle = document.querySelector(".menu-toggle");
    const nav = document.querySelector(".nav");
    if (!toggle || !nav) return;

    toggle.addEventListener("click", () => {
        const open = nav.classList.toggle("open");
        toggle.setAttribute("aria-expanded", String(open));
    });
}

/* Dropdowns: hover works via CSS; JS adds click/keyboard support for
   touch + accessibility. */
function initDropdowns() {
    const items = document.querySelectorAll(".nav-item.has-dropdown");
    const isMobile = () => window.matchMedia("(max-width: 900px)").matches;

    items.forEach((item) => {
        const trigger = item.querySelector(":scope > a");
        if (!trigger) return;

        trigger.addEventListener("click", (e) => {
            const href = trigger.getAttribute("href");
            // On touch/mobile, or for the Student "#" trigger, tap toggles the menu.
            if (isMobile() || href === "#") {
                e.preventDefault();
                const willOpen = !item.classList.contains("open");
                closeAll();
                item.classList.toggle("open", willOpen);
                trigger.setAttribute("aria-expanded", String(willOpen));
            }
        });

        trigger.addEventListener("keydown", (e) => {
            if (e.key === "Escape") { item.classList.remove("open"); trigger.setAttribute("aria-expanded", "false"); }
        });

        // Hovering any nav item clears a previously click-opened menu, so the
        // clicked dropdown doesn't persist while you hover a different one.
        // We also blur the focused trigger, otherwise CSS :focus-within keeps
        // the clicked menu open. (Keyboard nav uses Tab/Enter, not mouseenter.)
        item.addEventListener("mouseenter", () => {
            if (isMobile()) return;
            const active = document.activeElement;
            if (active && active.closest && active.closest(".nav-item.has-dropdown")) {
                active.blur();
            }
            items.forEach((other) => {
                if (other !== item) {
                    other.classList.remove("open");
                    const t = other.querySelector(":scope > a");
                    if (t) t.setAttribute("aria-expanded", "false");
                }
            });
        });
    });

    document.addEventListener("click", (e) => {
        if (!e.target.closest(".nav-item.has-dropdown")) closeAll();
    });
    document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeAll(); });

    function closeAll() {
        items.forEach((i) => {
            i.classList.remove("open");
            const t = i.querySelector(":scope > a");
            if (t) t.setAttribute("aria-expanded", "false");
        });
    }
}
