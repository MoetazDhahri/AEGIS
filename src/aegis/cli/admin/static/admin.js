// AEGIS Admin dashboard. Signs in with the company's Clerk instance and calls the admin API with a fresh Clerk
// session token on every request. All values from machines are written with textContent, never innerHTML.
"use strict";

(() => {
  const $ = (id) => document.getElementById(id);
  const state = { clerk: null, overview: null };
  const SEV = ["critical", "high", "medium", "low"];

  function el(tag, cls, text) { const n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined && text !== null) n.textContent = String(text); return n; }
  function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); return n; }
  function when(iso) {
    if (!iso) return "never";
    const d = new Date(iso); const mins = Math.round((Date.now() - d.getTime()) / 60000);
    if (mins < 1) return "just now"; if (mins < 60) return `${mins} min ago`;
    const h = Math.round(mins / 60); if (h < 48) return `${h} h ago`;
    return d.toLocaleDateString();
  }
  function toast(msg, bad) { const t = $("toast"); t.textContent = msg; t.className = `toast${bad ? " bad" : ""}`; t.hidden = false; clearTimeout(toast.t); toast.t = setTimeout(() => { t.hidden = true; }, 3200); }
  function gateError(msg) { const e = $("gate-error"); e.textContent = msg; e.hidden = false; }

  async function api(path, body) {
    const token = state.clerk && state.clerk.session ? await state.clerk.session.getToken() : "";
    const opts = { headers: { Authorization: `Bearer ${token}` }, cache: "no-store" };
    if (body !== undefined) { opts.method = "POST"; opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
    const res = await fetch(path, opts);
    let data = null; try { data = await res.json(); } catch (e) { data = null; }
    if (!res.ok) { const err = new Error((data && data.error) || `Request failed (${res.status}).`); err.status = res.status; throw err; }
    return data;
  }

  // ---- views ---------------------------------------------------------------------------------------
  function riskDot(worst) { return el("i", `risk ${worst || "none"}`); }

  function renderMap() {
    const box = clear($("topology"));
    const topo = state.overview.topology;
    if (!topo.length) {
      box.appendChild(el("div", "empty-state", "No machines yet. Create an enrollment token and share it with your team."));
      return;
    }
    topo.forEach((site, i) => {
      const card = el("div", "site");
      card.style.animationDelay = `${i * 60}ms`;
      const head = el("div", "site-head");
      const count = site.teams.reduce((n, t) => n + t.devices.length, 0);
      head.append(el("h3", "", site.site), el("span", "", `${count} ${count === 1 ? "machine" : "machines"}`));
      card.appendChild(head);
      const teams = el("div", "teams");
      for (const t of site.teams) {
        const team = el("div", "team");
        team.appendChild(el("div", "team-name", t.team));
        const row = el("div", "machines");
        for (const d of t.devices) {
          const m = el("button", "machine");
          m.type = "button";
          m.append(riskDot(d.summary.worst), el("span", "", d.name), el("span", "sub", d.owner));
          m.title = d.summary.flagged ? `${d.summary.flagged} findings, worst ${d.summary.worst}` : "Nothing flagged";
          m.addEventListener("click", () => openDevice(d.id));
          row.appendChild(m);
        }
        team.appendChild(row);
        teams.appendChild(team);
      }
      card.appendChild(teams);
      box.appendChild(card);
    });
  }

  function renderMachines() {
    const body = clear($("machines").querySelector("tbody"));
    const list = state.overview.devices.filter((d) => !d.revoked);
    if (!list.length) { const tr = el("tr"); const td = el("td", "muted", "No machines enrolled yet."); td.colSpan = 6; tr.appendChild(td); body.appendChild(tr); return; }
    for (const d of list) {
      const tr = el("tr", "click");
      const risk = el("td"); risk.append(riskDot(d.summary.worst), document.createTextNode(` ${d.summary.worst === "none" ? "Nothing flagged" : d.summary.worst}`));
      tr.append(el("td", "", d.name), el("td", "", d.owner), el("td", "", d.site), el("td", "", d.team), risk, el("td", "muted", when(d.last_seen)));
      tr.addEventListener("click", () => openDevice(d.id));
      body.appendChild(tr);
    }
  }

  async function renderTokens() {
    const body = clear($("tokens").querySelector("tbody"));
    let data;
    try { data = await api("/api/admin/tokens"); } catch (e) { toast(e.message, true); return; }
    if (!data.tokens.length) { const tr = el("tr"); const td = el("td", "muted", "No tokens yet."); td.colSpan = 5; tr.appendChild(td); body.appendChild(tr); return; }
    for (const t of data.tokens) {
      const tr = el("tr");
      const act = el("td"); const b = el("button", "danger-link", "Revoke"); b.type = "button";
      b.addEventListener("click", async () => { try { await api(`/api/admin/tokens/${encodeURIComponent(t.id)}/revoke`, {}); toast("Token revoked"); renderTokens(); } catch (e) { toast(e.message, true); } });
      act.appendChild(b);
      const expired = new Date(t.expires_at) < new Date();
      tr.append(el("td", "", t.label), el("td", "muted", when(t.created_at)), el("td", expired ? "muted" : "", expired ? "Expired" : new Date(t.expires_at).toLocaleDateString()), el("td", "", t.uses_left), act);
      body.appendChild(tr);
    }
  }

  async function openDevice(id) {
    let data;
    try { data = await api(`/api/admin/devices/${encodeURIComponent(id)}`); } catch (e) { toast(e.message, true); return; }
    const d = data.device;
    $("d-name").textContent = d.name;
    $("d-meta").textContent = `${d.owner}  |  ${d.site}, ${d.team}  |  ${d.os}, AEGIS ${d.version}  |  last report ${when(d.last_seen)}`;
    const body = clear($("d-body"));
    const edit = el("div", "edit-row");
    const name = el("input"); name.value = d.name; name.setAttribute("aria-label", "Machine name");
    const site = el("input"); site.value = d.site; site.setAttribute("aria-label", "Site");
    const team = el("input"); team.value = d.team; team.setAttribute("aria-label", "Team");
    edit.append(name, site, team);
    body.appendChild(edit);
    const acts = el("div", "drawer-actions");
    const save = el("button", "pill-btn primary", "Save"); save.type = "button";
    save.addEventListener("click", async () => { try { await api(`/api/admin/devices/${encodeURIComponent(id)}/update`, { name: name.value, site: site.value, team: team.value }); toast("Saved"); await load(); openDevice(id); } catch (e) { toast(e.message, true); } });
    const revoke = el("button", "pill-btn", "Remove machine"); revoke.type = "button";
    revoke.addEventListener("click", async () => {
      if (!window.confirm(`Remove ${d.name}? It will stop reporting until it enrolls again.`)) return;
      try { await api(`/api/admin/devices/${encodeURIComponent(id)}/revoke`, {}); toast("Machine removed"); $("drawer").hidden = true; await load(); } catch (e) { toast(e.message, true); }
    });
    acts.append(save, revoke);
    body.appendChild(acts);
    const reviews = (data.report && data.report.reviews) || [];
    if (!reviews.length) { body.appendChild(el("p", "muted", "This machine has not sent any review yet.")); }
    for (const r of reviews) {
      const det = el("details");
      const sum = el("summary");
      const worst = SEV.find((s) => (r.findings || []).some((f) => f.severity === s)) || "none";
      sum.append(riskDot(worst), el("span", "grow", r.name || "Review"), el("span", "muted", r.state === "confirmed" ? `${(r.findings || []).length} findings` : r.state));
      det.appendChild(sum);
      for (const f of r.findings || []) {
        const box = el("div", "finding");
        box.appendChild(el("h4", "", f.title));
        box.appendChild(el("p", "", `${f.severity} severity, ${f.status}`));
        if (f.explanation) box.appendChild(el("p", "", f.explanation));
        if (Array.isArray(f.path)) box.appendChild(el("div", "route", f.path.map((n) => n.ref).join("  ->  ")));
        det.appendChild(box);
      }
      if (!(r.findings || []).length) det.appendChild(el("p", "muted", "No risky route found."));
      body.appendChild(det);
    }
    $("drawer").hidden = false;
  }

  async function load() {
    state.overview = await api("/api/admin/overview");
    $("company").textContent = state.overview.company;
    renderMap();
    renderMachines();
  }

  function bind() {
    document.querySelectorAll("#tabs button").forEach((b) => b.addEventListener("click", () => {
      document.querySelectorAll("#tabs button").forEach((x) => x.classList.toggle("on", x === b));
      document.querySelectorAll(".pane").forEach((p) => p.classList.toggle("on", p.id === `pane-${b.dataset.tab}`));
      if (b.dataset.tab === "enroll") renderTokens();
    }));
    $("d-close").addEventListener("click", () => { $("drawer").hidden = true; });
    document.addEventListener("keydown", (e) => { if (e.key === "Escape") $("drawer").hidden = true; });
    $("tok-create").addEventListener("click", async () => {
      try {
        const r = await api("/api/admin/tokens", { label: $("tok-label").value, days: Number($("tok-days").value), uses: Number($("tok-uses").value) });
        const box = clear($("token-once"));
        box.append(el("p", "", "Copy this token now. It is shown only once."), el("code", "", r.token), el("p", "", `Server address: ${location.origin}`));
        box.hidden = false;
        $("tok-label").value = "";
        renderTokens();
      } catch (e) { toast(e.message, true); }
    });
  }

  async function signedIn() {
    try { await load(); } catch (e) {
      if (e.status === 401) { $("gate-title").textContent = "Access denied"; $("gate-sub").textContent = "This account is not an administrator of this workspace."; return; }
      gateError(e.message); return;
    }
    $("gate").hidden = true;
    $("console").hidden = false;
    const who = clear($("who"));
    const u = state.clerk.user || {};
    const out = el("button", "text-btn", "Sign out"); out.type = "button";
    out.addEventListener("click", async () => { await state.clerk.signOut(); location.reload(); });
    who.append(el("span", "", u.username || u.firstName || "Admin"), out);
    setInterval(() => { load().catch(() => {}); }, 60000);
  }

  async function start() {
    bind();
    let cfg;
    try { cfg = await (await fetch("/api/admin/config", { cache: "no-store" })).json(); } catch (e) { gateError("The admin server is unreachable."); return; }
    document.title = `${cfg.company} | AEGIS Admin`;
    if (!cfg.ready) { $("gate-title").textContent = "Sign-in unavailable"; $("gate-sub").textContent = "Clerk is not configured on this server yet. See the admin setup guide."; return; }
    const s = document.createElement("script");
    s.src = `https://${cfg.frontend_api}/npm/@clerk/clerk-js@5/dist/clerk.browser.js`;
    s.async = true; s.crossOrigin = "anonymous";
    s.setAttribute("data-clerk-publishable-key", cfg.publishable_key);
    s.addEventListener("error", () => gateError("Sign-in service unreachable. Check your connection."));
    s.addEventListener("load", async () => {
      state.clerk = window.Clerk;
      try {
        await state.clerk.load({ telemetry: false, appearance: { variables: { colorBackground: "#1c1c1c", colorText: "#ededed", colorTextSecondary: "#a8a8a8", colorPrimary: "#ededed", colorTextOnPrimaryBackground: "#161616", colorInputBackground: "#161616", colorInputText: "#ededed", colorNeutral: "#ededed", borderRadius: "10px" }, elements: { socialButtonsProviderIcon__github: { filter: "invert(1)" } } } });
      } catch (e) { gateError("Sign-in could not start. Try again."); return; }
      if (state.clerk.user) { signedIn(); return; }
      state.clerk.mountSignIn($("clerk"), { forceRedirectUrl: location.href });
      state.clerk.addListener(({ session }) => { if (session && $("console").hidden) signedIn(); });
    });
    document.head.appendChild(s);
  }
  document.addEventListener("DOMContentLoaded", start);
})();
