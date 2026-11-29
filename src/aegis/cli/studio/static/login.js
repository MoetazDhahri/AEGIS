// AEGIS Studio sign-in page. Loads Clerk's script from the instance's own Frontend API (the only page that may),
// lets the person sign in with GitHub, then hands the Clerk session token to Studio, which verifies it locally.
// Everything is written with textContent; no project data is ever on this page.
"use strict";

(() => {
  const $ = (id) => document.getElementById(id);
  const SVG = "http://www.w3.org/2000/svg";
  const ICONS = {
    logo: [["path", { d: "M12 2.5 21.5 12 12 21.5 2.5 12Z" }], ["path", { d: "M12 8.6 15.4 12 12 15.4 8.6 12Z", fill: "currentColor", stroke: "none" }]],
    lock: [["rect", { x: 5.5, y: 10.5, width: 13, height: 9.5, rx: 2 }], ["path", { d: "M8.5 10.5V8a3.5 3.5 0 0 1 7 0v2.5" }]],
    eye: [["path", { d: "M2.5 12s3.5-6.5 9.5-6.5 9.5 6.5 9.5 6.5-3.5 6.5-9.5 6.5S2.5 12 2.5 12Z" }], ["circle", { cx: 12, cy: 12, r: 2.5 }]],
    shield: [["path", { d: "M12 3 19 6v5.5c0 4.3-2.9 7.6-7 9.5-4.1-1.9-7-5.2-7-9.5V6Z" }]],
  };
  function icon(name) {
    const s = document.createElementNS(SVG, "svg");
    s.setAttribute("viewBox", "0 0 24 24");
    s.setAttribute("class", "ico");
    s.setAttribute("aria-hidden", "true");
    for (const [tag, attrs] of ICONS[name] || []) {
      const n = document.createElementNS(SVG, tag);
      for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, String(v));
      s.appendChild(n);
    }
    return s;
  }
  function el(tag, cls, text) { const n = document.createElement(tag); if (cls) n.className = cls; if (text) n.textContent = text; return n; }
  function ss(key, value) {
    try { if (value === undefined) return sessionStorage.getItem(key); if (value === null) sessionStorage.removeItem(key); else sessionStorage.setItem(key, value); } catch (e) { /* blocked */ }
    return null;
  }

  function launchKey() {
    const m = /(?:^|[#&])t=([A-Za-z0-9_-]{16,})/.exec(location.hash);
    if (m) { ss("aegis-studio-token", m[1]); history.replaceState(null, "", location.pathname + location.search); return m[1]; }
    return ss("aegis-studio-token") || "";
  }
  const key = launchKey();

  async function post(path, body) {
    const res = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json", "X-Aegis-Token": key }, body: JSON.stringify(body || {}), cache: "no-store" });
    let data = null;
    try { data = await res.json(); } catch (e) { data = null; }
    if (!res.ok) { const err = new Error((data && data.error) || `Request failed (${res.status}).`); err.hint = data && data.hint; throw err; }
    return data;
  }
  function showError(message, hint) {
    const e = $("error");
    e.textContent = hint ? `${message} ${hint}` : message;
    e.hidden = false;
    $("busy").hidden = true;
  }
  function enter(session) { ss("aegis-studio-session", session); location.replace("/"); }

  function setupSteps(problem) {
    $("title").textContent = "Sign-in unavailable";
    $("sub").textContent = "GitHub sign-in has not been configured for this workspace. Contact your administrator.";
    const box = $("setup");
    const d = el("details", "admin-setup");
    d.appendChild(el("summary", "", "Administrator setup"));
    const steps = [
      "In Clerk, create an application and enable GitHub under Social connections.",
      "Copy the publishable key and the JWT public key (PEM) from API keys.",
      "Set them in the workspace environment and restart AEGIS Studio:",
    ];
    const ol = el("ol", "setup-steps");
    steps.forEach((s) => ol.appendChild(el("li", "", s)));
    d.appendChild(ol);
    d.appendChild(el("pre", "setup-code", "AEGIS_CLERK_PUBLISHABLE_KEY=pk_live_...\nAEGIS_CLERK_JWT_KEY=\"-----BEGIN PUBLIC KEY-----\\n...\\n-----END PUBLIC KEY-----\""));
    if (problem) d.appendChild(el("p", "login-sub", `Status: ${problem}`));
    box.appendChild(d);
    box.hidden = false;
  }

  function localMode() {
    $("title").textContent = "Sign in";
    $("sub").textContent = "Enter your name to continue. It is recorded on the decisions you approve.";
    $("local").hidden = false;
    const go = async () => {
      try { const r = await post("/api/auth/local", { display: $("local-name").value }); enter(r.session); }
      catch (e) { showError(e.message, e.hint); }
    };
    $("local-go").addEventListener("click", go);
    $("local-name").addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
    $("local-name").focus();
  }

  async function exchange(clerk) {
    $("busy").hidden = false;
    try {
      const token = await clerk.session.getToken();
      const u = clerk.user || {};
      const display = u.username || [u.firstName, u.lastName].filter(Boolean).join(" ") || "GitHub user";
      const r = await post("/api/auth/clerk", { token, display });
      enter(r.session);
    } catch (e) {
      showError(e.message, e.hint);
    }
  }

  // Clerk Core 3: clerk-js 6 no longer bundles the sign-in UI, which ships separately as @clerk/ui 1. Clerk refuses
  // older majors ("outdated version of Clerk"), so both are pinned to the current majors and loaded in order.
  const CLERK_JS = "@clerk/clerk-js@6/dist/clerk.browser.js";
  const CLERK_UI = "@clerk/ui@1/dist/ui.browser.js";
  function loadScript(src, attrs) {
    return new Promise((resolve, reject) => {
      const s = document.createElement("script");
      s.src = src;
      s.async = true;
      s.crossOrigin = "anonymous";
      for (const [k, v] of Object.entries(attrs || {})) s.setAttribute(k, v);
      s.addEventListener("load", resolve);
      s.addEventListener("error", () => reject(new Error("unreachable")));
      document.head.appendChild(s);
    });
  }

  async function clerkMode(cfg) {
    const base = `https://${cfg.frontend_api}/npm/`;
    try {
      await loadScript(base + CLERK_UI);
      await loadScript(base + CLERK_JS, { "data-clerk-publishable-key": cfg.publishable_key });
    } catch (e) { showError("Sign-in service unreachable.", "Check your connection and try again."); return; }
    const clerk = window.Clerk;
    if (!clerk || !window.__internal_ClerkUICtor) { showError("Sign-in could not start. Try again."); return; }
    try {
      await clerk.load({
        ui: { ClerkUI: window.__internal_ClerkUICtor },
        telemetry: false,
        appearance: {
          variables: { colorBackground: "#1c1c1c", colorForeground: "#ededed", colorMutedForeground: "#a8a8a8", colorPrimary: "#ededed", colorPrimaryForeground: "#161616", colorInput: "#161616", colorInputForeground: "#ededed", colorNeutral: "#ededed", borderRadius: "10px" },
          elements: { socialButtonsProviderIcon__github: { filter: "invert(1)" } },
        },
      });
    } catch (e) { showError("Sign-in could not start. Try again."); return; }
    if (new URLSearchParams(location.search).get("signout") === "1" && clerk.user) {
      await clerk.signOut();
      history.replaceState(null, "", location.pathname);
    }
    if (clerk.user && clerk.session) { exchange(clerk); return; }
    clerk.mountSignIn($("clerk"), { forceRedirectUrl: `${location.origin}/login`, signUpForceRedirectUrl: `${location.origin}/login` });
    clerk.addListener(({ session }) => { if (session) exchange(clerk); });
  }

  async function start() {
    document.querySelectorAll("i[data-icon]").forEach((n) => n.appendChild(icon(n.dataset.icon)));
    if (!key) { $("title").textContent = "Session ended"; $("sub").textContent = "Reopen AEGIS Studio to continue."; return; }
    let cfg;
    try {
      const res = await fetch("/api/auth/config", { headers: { "X-Aegis-Token": key }, cache: "no-store" });
      if (!res.ok) throw new Error("This session has ended. Reopen AEGIS Studio to continue.");
      cfg = await res.json();
    } catch (e) { showError(e.message); return; }
    if (cfg.mode === "off") localMode();
    else if (!cfg.ready) setupSteps(cfg.problem);
    else clerkMode(cfg);
  }
  document.addEventListener("DOMContentLoaded", start);
})();
