// AEGIS Admin dashboard. Signs in with the company's Clerk instance and calls the admin API with a fresh Clerk
// session token on every request. Every value from a machine is written with textContent, never innerHTML.
"use strict";

(() => {
  const $ = (id) => document.getElementById(id);
  const SVG = "http://www.w3.org/2000/svg";
  const SEV = ["critical", "high", "medium", "low"];
  const SEV_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", none: "Nothing flagged" };
  const SEV_VAR = { critical: "--crit", high: "--high", medium: "--med", low: "--low", none: "--ok" };
  const CLASS = { 1: "Private data meets untrusted input and an outside send", 2: "Write power over production", 3: "Risky action without confirmation", 4: "Unvetted dependency", 5: "Impersonable tool server", 6: "Auto-run configuration", 7: "Unbounded delegation", 8: "Secret in a tool definition", 9: "Stale or unpinned tool" };
  const PAGES = { overview: ["Overview", "How your fleet stands right now."], network: ["Network", "Every enrolled machine, by site and team."], machines: ["Machines", "Search and open any enrolled machine."], findings: ["Findings", "The same issue across machines, most severe first."], enroll: ["Enrollment", "Issue tokens so employees can connect AEGIS Studio."] };

  // ---- icons drawn for AEGIS on a 24px grid, 1.6 stroke ------------------------------------------------
  const P = (d) => ["path", { d }];
  const C = (cx, cy, r, f) => ["circle", { cx, cy, r, ...(f ? { fill: "currentColor", stroke: "none" } : {}) }];
  const R = (x, y, w, h, rx) => ["rect", { x, y, width: w, height: h, rx }];
  const ICONS = {
    logo: [P("M12 2.5 21.5 12 12 21.5 2.5 12Z"), ["path", { d: "M12 8.6 15.4 12 12 15.4 8.6 12Z", fill: "currentColor", stroke: "none" }]],
    gauge: [P("M4.5 16.5a8 8 0 1 1 15 0"), P("M12 13.5l3.6-4.2"), C(12, 13.8, 1.3, true)],
    network: [C(12, 5.5, 2.2), C(5, 18, 2.2), C(19, 18, 2.2), C(12, 13, 1.6, true), P("M12 7.7V11.4"), P("M10.7 14 6.6 16.6"), P("M13.3 14l4.1 2.6")],
    laptop: [R(4.5, 5.5, 15, 10, 1.8), P("M2.5 18.5h19")],
    alert: [P("M12 4 21 19.5H3Z"), P("M12 10v4.5"), P("M12 17.4v.1")],
    key: [C(8, 15, 3.6), P("M10.6 12.4 19 4"), P("M15.5 7.5l2.5 2.5"), P("M17.5 5.5l1.8 1.8")],
    logout: [P("M14 4h4.5v16H14"), P("M10 8l-4 4 4 4"), P("M6 12h9")],
    refresh: [P("M19.5 12a7.5 7.5 0 1 1-2.2-5.3"), P("M19.5 4.5v4h-4")],
    search: [C(11, 11, 6), P("M20 20l-4.6-4.6")],
    plus: [P("M12 5v14"), P("M5 12h14")],
    close: [P("M6.5 6.5l11 11"), P("M17.5 6.5l-11 11")],
    chev: [P("M9.5 6l6 6-6 6")],
    building: [R(5, 3.5, 10, 17, 1.2), P("M15 9.5h4v11h-4"), P("M8 7.5h1"), P("M11 7.5h1"), P("M8 11h1"), P("M11 11h1"), P("M8 14.5h1"), P("M11 14.5h1"), P("M3 20.5h18")],
    users: [C(9, 8.5, 3.2), P("M3.5 19c.9-3.2 3-4.8 5.5-4.8s4.6 1.6 5.5 4.8"), P("M15.5 5.6a3 3 0 0 1 0 5.8"), P("M17 14.6c1.8.5 3 2 3.6 4.4")],
    clock: [C(12, 12, 8.5), P("M12 7.5V12l3 2")],
    copy: [R(8.5, 8.5, 11, 11, 2), P("M15.5 8.5V6a1.5 1.5 0 0 0-1.5-1.5H6A1.5 1.5 0 0 0 4.5 6v8A1.5 1.5 0 0 0 6 15.5h2.5")],
    trash: [P("M5 7h14"), P("M9.5 7V5h5v2"), P("M7 7l1 13h8l1-13")],
    pencil: [P("M5 19h4L19.5 8.5l-4-4L5 15Z"), P("M13.5 6.5l4 4")],
    chip: [R(6.5, 6.5, 11, 11, 2), P("M9.5 3v3.5"), P("M14.5 3v3.5"), P("M9.5 17.5V21"), P("M14.5 17.5V21"), P("M3 9.5h3.5"), P("M3 14.5h3.5"), P("M17.5 9.5H21"), P("M17.5 14.5H21")],
    user: [C(12, 8.5, 3.5), P("M5 20c1.2-3.6 3.8-5.5 7-5.5s5.8 1.9 7 5.5")],
    review: [P("M7 3h7l4.5 4.5V21H7Z"), P("M14 3v4.5h4.5"), P("M10 13l2 2 3.5-4")],
    shield: [P("M12 3 19 6v5.5c0 4.3-2.9 7.6-7 9.5-4.1-1.9-7-5.2-7-9.5V6Z"), P("M9 12l2.2 2.2L15.5 10")],
  };
  function icon(name) {
    const s = document.createElementNS(SVG, "svg");
    s.setAttribute("viewBox", "0 0 24 24"); s.setAttribute("class", "ico"); s.setAttribute("aria-hidden", "true");
    for (const [tag, attrs] of ICONS[name] || []) { const n = document.createElementNS(SVG, tag); for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, String(v)); s.appendChild(n); }
    return s;
  }
  function el(tag, cls, text) { const n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined && text !== null) n.textContent = String(text); return n; }
  function svg(tag, attrs, text) { const n = document.createElementNS(SVG, tag); for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, String(v)); if (text !== undefined) n.textContent = String(text); return n; }
  function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); return n; }
  function dot(sev) { return el("span", `dot r-${sev || "none"}`); }
  function badge(sev) { const b = el("span", `badge ${sev || "none"}`); b.append(dot(sev), document.createTextNode(SEV_LABEL[sev || "none"] || sev)); return b; }
  function when(iso) {
    if (!iso) return "never";
    const mins = Math.round((Date.now() - new Date(iso).getTime()) / 60000);
    if (mins < 1) return "just now"; if (mins < 60) return `${mins} min ago`;
    const h = Math.round(mins / 60); if (h < 48) return `${h} h ago`;
    return new Date(iso).toLocaleDateString();
  }
  function toast(msg, bad) { const t = $("toast"); t.textContent = msg; t.className = `toast${bad ? " bad" : ""}`; t.hidden = false; clearTimeout(toast.t); toast.t = setTimeout(() => { t.hidden = true; }, 3000); }
  function plural(n, one, many) { return `${n} ${n === 1 ? one : many}`; }
  function emptyRow(tbody, cols, text) { const tr = el("tr"); const td = el("td", "muted", text); td.colSpan = cols; tr.appendChild(td); tbody.appendChild(tr); }

  const state = { clerk: null, overview: null, findings: [], page: "overview", timer: 0, jury: "" };
  // A read-only jury session lives in this tab only (sessionStorage); the server signs and expires it.
  const JURY_KEY = "aegis-admin-jury";
  function juryStore(value) {
    try { if (value === undefined) return sessionStorage.getItem(JURY_KEY) || ""; if (value) sessionStorage.setItem(JURY_KEY, value); else sessionStorage.removeItem(JURY_KEY); } catch (e) { /* blocked */ }
    return "";
  }

  async function api(path, body) {
    const token = state.jury || (state.clerk && state.clerk.session ? await state.clerk.session.getToken() : "");
    const opts = { headers: { Authorization: `Bearer ${token}` }, cache: "no-store" };
    if (body !== undefined) { opts.method = "POST"; opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
    const res = await fetch(path, opts);
    let data = null; try { data = await res.json(); } catch (e) { data = null; }
    if (!res.ok) { const err = new Error((data && data.error) || `Request failed (${res.status}).`); err.status = res.status; throw err; }
    return data;
  }
  const active = () => (state.overview ? state.overview.devices.filter((d) => !d.revoked) : []);

  // ---- overview ------------------------------------------------------------------------------------
  function renderOverview() {
    const devs = active();
    const atRisk = devs.filter((d) => ["critical", "high"].includes(d.summary.worst));
    const findings = devs.reduce((n, d) => n + d.summary.flagged, 0);
    const today = devs.filter((d) => d.last_seen && Date.now() - new Date(d.last_seen).getTime() < 86400000);
    const k = clear($("kpis"));
    const tiles = [
      ["laptop", "Machines", devs.length, "enrolled and reporting", false],
      ["alert", "At risk", atRisk.length, "with a critical or high finding", atRisk.length > 0],
      ["review", "Findings", findings, "across the latest reports", false],
      ["clock", "Reported today", today.length, `of ${plural(devs.length, "machine", "machines")}`, false],
    ];
    tiles.forEach(([ic, label, value, sub, alert], i) => {
      const t = el("div", `kpi${alert ? " alert" : ""}`); t.style.animationDelay = `${i * 50}ms`;
      const top = el("div", "kpi-top"); const box = el("span", "kpi-ico"); box.appendChild(icon(ic)); top.append(box, document.createTextNode(label));
      t.append(top, el("b", "", value), el("small", "", sub)); k.appendChild(t);
    });
    const counts = Object.fromEntries([...SEV, "none"].map((s) => [s, devs.filter((d) => d.summary.worst === s).length]));
    const dist = clear($("dist")); const legend = clear($("dist-legend"));
    for (const s of [...SEV, "none"]) {
      if (devs.length && counts[s]) { const seg = el("span", `r-${s}`); seg.style.width = `${(100 * counts[s]) / devs.length}%`; seg.title = `${SEV_LABEL[s]}: ${counts[s]}`; dist.appendChild(seg); }
      const l = el("span"); l.append(dot(s), document.createTextNode(`${SEV_LABEL[s]}  ${counts[s]}`)); legend.appendChild(l);
    }
    const rank = (d) => (SEV.indexOf(d.summary.worst) + 1 || 9) * 1000 - d.summary.flagged;
    fillRows($("attention"), devs.filter((d) => d.summary.worst !== "none").sort((a, b) => rank(a) - rank(b)).slice(0, 6), (d) => plural(d.summary.flagged, "finding", "findings"), "Nothing needs attention.");
    fillRows($("latest"), [...devs].sort((a, b) => String(b.last_seen).localeCompare(String(a.last_seen))).slice(0, 6), (d) => `${d.site}, ${d.team}`, "No machine has reported yet.", (d) => when(d.last_seen));
  }
  function fillRows(ul, list, sub, empty, right) {
    clear(ul);
    if (!list.length) { ul.appendChild(el("li", "empty", empty)); return; }
    for (const d of list) {
      const li = el("li"); li.tabIndex = 0;
      const ic = el("span", "row-ico"); ic.append(icon("laptop"), dot(d.summary.worst));
      const mid = el("div"); mid.append(el("div", "t", d.name), el("div", "s", `${d.owner}  ·  ${sub(d)}`));
      li.append(ic, mid, right ? el("span", "r", right(d)) : badge(d.summary.worst));
      li.addEventListener("click", () => openDevice(d.id));
      li.addEventListener("keydown", (e) => { if (e.key === "Enter") openDevice(d.id); });
      ul.appendChild(li);
    }
  }

  // ---- network topology: a radial tree of company, sites, teams and machines --------------------------
  function renderTopology() {
    const g = clear($("topo"));
    const topo = state.overview.topology;
    const legend = clear($("topo-legend"));
    for (const s of [...SEV, "none"]) { const l = el("span"); l.append(dot(s), document.createTextNode(SEV_LABEL[s])); legend.appendChild(l); }
    const W = 1000, H = 760, cx = W / 2, cy = H / 2;
    g.setAttribute("viewBox", `0 0 ${W} ${H}`);
    if (!topo.length) { g.appendChild(svg("text", { x: cx, y: cy, "text-anchor": "middle", class: "label" }, "No machines yet. Create an enrollment token to get started.")); return; }
    const machines = topo.reduce((n, s) => n + s.teams.reduce((m, t) => m + t.devices.length, 0), 0);
    const r1 = 120, r2 = 230, r3 = 320;
    const edges = svg("g", {}); const nodes = svg("g", {});
    g.append(edges, nodes);
    const pos = (r, a) => [cx + r * Math.cos(a), cy + r * Math.sin(a)];
    const curve = (x1, y1, x2, y2) => { const mx = (x1 + x2) / 2, my = (y1 + y2) / 2; return `M${x1},${y1} Q${mx + (my - cy) * 0.12},${my - (mx - cx) * 0.12} ${x2},${y2}`; };
    const edge = (d, sev) => { const p = svg("path", { d, class: `edge${sev === "critical" || sev === "high" ? " hot" : ""}` }); if (sev === "critical" || sev === "high") p.style.stroke = `var(${SEV_VAR[sev]})`; edges.appendChild(p); };
    const worstOf = (devs) => SEV.find((s) => devs.some((d) => d.summary.worst === s)) || "none";
    const total = Math.max(machines, 1);
    let a0 = -Math.PI / 2; let k = 0;
    for (const site of topo) {
      const siteDevs = site.teams.flatMap((t) => t.devices);
      const siteCount = siteDevs.length || 1;
      const span = (2 * Math.PI * siteCount) / total;
      const [sx, sy] = pos(r1, a0 + span / 2);
      edge(curve(cx, cy, sx, sy), worstOf(siteDevs));
      let b0 = a0;
      for (const team of site.teams) {
        const tspan = (span * Math.max(team.devices.length, 1)) / siteCount;
        const [tx, ty] = pos(r2, b0 + tspan / 2);
        edge(curve(sx, sy, tx, ty), worstOf(team.devices));
        team.devices.forEach((d, i) => {
          const am = b0 + (tspan * (i + 0.5)) / team.devices.length;
          const [mx, my] = pos(r3 + (machines > 40 ? (i % 2) * 22 : 0), am);
          const sev = d.summary.worst; const hot = sev === "critical" || sev === "high";
          edge(curve(tx, ty, mx, my), sev);
          const m = svg("g", { class: "machine node-in", tabindex: 0, role: "button", "aria-label": `${d.name}, ${SEV_LABEL[sev]}` });
          m.style.animationDelay = `${200 + Math.min(k++, 60) * 16}ms`;
          const color = `var(${SEV_VAR[sev] || "--ok"})`;
          if (hot) { const h = svg("circle", { cx: mx, cy: my, r: 7, class: "halo" }); h.style.stroke = color; m.appendChild(h); }
          const core = svg("circle", { cx: mx, cy: my, r: 7, class: "core" }); core.style.fill = color; m.appendChild(core);
          if (machines <= 48) {
            const right = Math.cos(am) >= 0;
            m.appendChild(svg("text", { x: mx + (right ? 13 : -13), y: my + 4, "text-anchor": right ? "start" : "end", class: "label" }, d.name));
          }
          m.appendChild(svg("title", {}, `${d.name} (${d.owner}): ${SEV_LABEL[sev]}`));
          m.addEventListener("click", () => openDevice(d.id));
          m.addEventListener("keydown", (e) => { if (e.key === "Enter") openDevice(d.id); });
          nodes.appendChild(m);
        });
        const tn = svg("g", { class: "team node-in" }); tn.style.animationDelay = "120ms";
        tn.append(svg("circle", { cx: tx, cy: ty, r: 6 }), svg("text", { x: tx, y: ty - 12, "text-anchor": "middle", class: "label" }, team.team));
        nodes.appendChild(tn);
        b0 += tspan;
      }
      const sn = svg("g", { class: "site node-in" }); sn.style.animationDelay = "60ms";
      sn.append(svg("circle", { cx: sx, cy: sy, r: 10 }), svg("text", { x: sx, y: sy - 16, "text-anchor": "middle", class: "label big" }, site.site));
      nodes.appendChild(sn);
      a0 += span;
    }
    const hub = svg("g", { class: "hub node-in" });
    hub.append(svg("circle", { cx, cy, r: 26 }), svg("path", { d: `M${cx} ${cy - 11} L${cx + 11} ${cy} L${cx} ${cy + 11} L${cx - 11} ${cy} Z`, fill: "none", stroke: "currentColor", "stroke-width": 1.6 }), svg("text", { x: cx, y: cy + 46, "text-anchor": "middle", class: "label big" }, state.overview.company));
    nodes.appendChild(hub);
  }

  // ---- machines --------------------------------------------------------------------------------------
  function renderMachines() {
    const sel = $("f-site"); const keep = sel.value;
    const sites = [...new Set(active().map((d) => d.site))].sort();
    clear(sel); sel.appendChild(new Option("All sites", "")); sites.forEach((s) => sel.appendChild(new Option(s, s))); sel.value = sites.includes(keep) ? keep : "";
    const q = $("q").value.toLowerCase().trim(); const site = sel.value; const risk = $("f-risk").value;
    const list = active().filter((d) => (!q || `${d.name} ${d.owner} ${d.site} ${d.team}`.toLowerCase().includes(q)) && (!site || d.site === site) && (!risk || d.summary.worst === risk));
    const body = clear($("machines").querySelector("tbody"));
    if (!list.length) { emptyRow(body, 6, active().length ? "No machine matches these filters." : "No machines enrolled yet. Create a token under Enrollment."); return; }
    for (const d of list) {
      const tr = el("tr", "click"); tr.tabIndex = 0;
      const who = el("td"); const w = el("div", "who"); w.append(icon("laptop"), el("span", "", d.name)); who.appendChild(w);
      const rk = el("td"); rk.appendChild(badge(d.summary.worst));
      tr.append(who, el("td", "", d.owner), el("td", "", `${d.site}, ${d.team}`), rk, el("td", "", d.summary.flagged), el("td", "muted", when(d.last_seen)));
      tr.addEventListener("click", () => openDevice(d.id));
      tr.addEventListener("keydown", (e) => { if (e.key === "Enter") openDevice(d.id); });
      body.appendChild(tr);
    }
  }

  // ---- findings across the fleet ---------------------------------------------------------------------
  async function renderFindings() {
    const box = clear($("findings"));
    try { state.findings = (await api("/api/admin/findings")).findings; } catch (e) { box.appendChild(el("p", "topo-empty", e.message)); return; }
    $("count-findings").textContent = state.findings.length || "";
    if (!state.findings.length) { box.appendChild(el("p", "topo-empty", "No findings reported. Either the tested paths held or no review has been sent yet.")); return; }
    for (const f of state.findings) {
      const det = el("details"); const sum = el("summary");
      const chev = icon("chev"); chev.classList.add("chev");
      const mid = el("div"); mid.append(el("div", "ft", f.title), el("div", "fs", `${CLASS[f.flaw_class] || "Finding"}${f.confirmed ? "  ·  proven by an attack" : "  ·  flagged, not proven"}`));
      sum.append(chev, mid, badge(f.severity), el("span", "muted", plural(f.machines.length, "machine", "machines")));
      det.appendChild(sum);
      const body = el("div", "fbody");
      if (f.explanation) body.appendChild(el("p", "", f.explanation));
      const chips = el("div", "chips");
      f.machines.forEach((m) => { const b = el("button"); b.type = "button"; b.append(icon("laptop"), document.createTextNode(m.name)); b.title = m.review; b.addEventListener("click", () => openDevice(m.id)); chips.appendChild(b); });
      body.appendChild(chips); det.appendChild(body); box.appendChild(det);
    }
  }

  // ---- enrollment --------------------------------------------------------------------------------------
  function copyButton(text) {
    const b = el("button", "btn-ghost"); b.type = "button"; b.append(icon("copy"), document.createTextNode("Copy"));
    b.addEventListener("click", async () => { try { await navigator.clipboard.writeText(text); toast("Copied"); } catch (e) { toast("Copy failed. Select the text instead.", true); } });
    return b;
  }
  async function renderTokens() {
    const body = $("tokens").querySelector("tbody");
    let data; try { data = await api("/api/admin/tokens"); } catch (e) { toast(e.message, true); return; }
    clear(body);
    if (!data.tokens.length) { emptyRow(body, 5, "No tokens yet."); return; }
    for (const t of data.tokens) {
      const tr = el("tr"); const expired = new Date(t.expires_at) < new Date();
      const act = el("td");
      {
        const b = el("button", "btn-danger rw"); b.type = "button"; b.append(icon("trash"), document.createTextNode("Revoke"));
        b.addEventListener("click", async () => { try { await api(`/api/admin/tokens/${encodeURIComponent(t.id)}/revoke`, {}); toast("Token revoked"); renderTokens(); } catch (e) { toast(e.message, true); } });
        act.appendChild(b);
      }
      const spent = Number(t.uses_left) <= 0;
      const status = expired ? "Expired" : spent ? "Used up" : new Date(t.expires_at).toLocaleDateString();
      tr.append(el("td", "", t.label), el("td", "muted", when(t.created_at)), el("td", expired || spent ? "muted" : "", status), el("td", "", t.uses_left), act);
      body.appendChild(tr);
    }
  }

  // ---- machine drawer ----------------------------------------------------------------------------------
  function closeDrawer() { $("drawer").hidden = true; $("scrim").hidden = true; }
  async function openDevice(id) {
    let data; try { data = await api(`/api/admin/devices/${encodeURIComponent(id)}`); } catch (e) { toast(e.message, true); return; }
    const d = data.device; const s = data.summary;
    const ic = clear($("d-icon")); ic.append(icon("laptop"), dot(s.worst));
    $("d-name").textContent = d.name;
    $("d-meta").textContent = `Last report ${when(d.last_seen)}  ·  enrolled ${new Date(d.enrolled_at).toLocaleDateString()}`;
    const body = clear($("d-body"));
    const facts = el("div", "facts");
    for (const [ic2, text] of [["user", d.owner], ["building", d.site], ["users", d.team], ["chip", `${d.os}, AEGIS ${d.version}`]]) { const f = el("div", "fact"); f.append(icon(ic2), el("span", "", text)); f.title = text; facts.appendChild(f); }
    body.appendChild(facts);

    const edit = el("details", "sec rw"); const es = el("summary"); const ech = icon("chev"); ech.classList.add("chev");
    es.append(ech, icon("pencil"), el("span", "grow", "Edit details")); edit.appendChild(es);
    const row = el("div", "edit-row");
    const field = (value, label) => { const i = el("input"); i.value = value; i.maxLength = 80; i.setAttribute("aria-label", label); i.placeholder = label; return i; };
    const name = field(d.name, "Machine name"); const site = field(d.site, "Site"); const team = field(d.team, "Team");
    row.append(name, site, team); edit.appendChild(row);
    const acts = el("div", "drawer-actions");
    const save = el("button", "btn-primary", "Save"); save.type = "button";
    save.addEventListener("click", async () => { try { await api(`/api/admin/devices/${encodeURIComponent(id)}/update`, { name: name.value, site: site.value, team: team.value }); toast("Saved"); await load(); openDevice(id); } catch (e) { toast(e.message, true); } });
    const rm = el("button", "btn-danger"); rm.type = "button"; rm.append(icon("trash"), document.createTextNode("Remove machine"));
    rm.addEventListener("click", async () => { if (!window.confirm(`Remove ${d.name}? It stops reporting until it enrolls again.`)) return; try { await api(`/api/admin/devices/${encodeURIComponent(id)}/revoke`, {}); toast("Machine removed"); closeDrawer(); await load(); } catch (e) { toast(e.message, true); } });
    acts.append(save, rm); edit.appendChild(acts); body.appendChild(edit);

    const reviews = (data.report && data.report.reviews) || [];
    if (!reviews.length) body.appendChild(el("p", "muted", "This machine has not sent a review yet."));
    reviews.forEach((r, i) => {
      const det = el("details", "sec"); if (i === 0) det.open = true;
      const sum = el("summary"); const ch = icon("chev"); ch.classList.add("chev");
      const fs = r.findings || [];
      const worst = SEV.find((x) => fs.some((f) => f.severity === x)) || "none";
      sum.append(ch, icon("review"), el("span", "grow", r.name || "Review"), badge(worst)); det.appendChild(sum);
      for (const f of fs) {
        const box = el("div", "finding"); const h = el("h4"); h.append(dot(f.severity), document.createTextNode(f.title || "Finding")); box.appendChild(h);
        box.appendChild(el("p", "", `${SEV_LABEL[f.severity] || f.severity} severity  ·  ${f.status === "confirmed" ? "proven by an attack" : "flagged, not proven"}`));
        if (f.explanation) box.appendChild(el("p", "", f.explanation));
        if (Array.isArray(f.path) && f.path.length) {
          const rt = el("div", "route");
          f.path.forEach((n, j) => { if (j) rt.appendChild(document.createTextNode("to")); rt.appendChild(el("span", "", (n && n.ref) || String(n))); });
          box.appendChild(rt);
        }
        det.appendChild(box);
      }
      if (!fs.length) det.appendChild(el("p", "muted", "No risky route found in this review."));
      body.appendChild(det);
    });
    $("drawer").hidden = false; $("scrim").hidden = false; $("d-close").focus();
  }

  // ---- navigation and data -------------------------------------------------------------------------------
  function show(page) {
    state.page = page;
    document.querySelectorAll("#nav button").forEach((b) => b.classList.toggle("on", b.dataset.page === page));
    document.querySelectorAll(".page").forEach((p) => p.classList.toggle("on", p.id === `page-${page}`));
    $("page-title").textContent = PAGES[page][0]; $("page-sub").textContent = PAGES[page][1];
    document.title = `${PAGES[page][0]} | AEGIS Admin`;
    if (page === "network") renderTopology();
    if (page === "findings") renderFindings();
    if (page === "enroll") renderTokens();
  }
  async function load() {
    const sync = $("sync"); sync.classList.add("busy"); $("sync-text").textContent = "Updating";
    try {
      state.overview = await api("/api/admin/overview");
      $("company").textContent = state.overview.company;
      $("count-machines").textContent = active().length || "";
      renderOverview(); renderMachines();
      if (state.page === "network") renderTopology();
      $("sync-text").textContent = `Updated ${new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`;
    } finally { sync.classList.remove("busy"); }
  }

  function bind() {
    document.querySelectorAll("i[data-icon]").forEach((n) => n.appendChild(icon(n.dataset.icon)));
    document.querySelectorAll("#nav button").forEach((b) => b.addEventListener("click", () => show(b.dataset.page)));
    $("d-close").addEventListener("click", closeDrawer); $("scrim").addEventListener("click", closeDrawer);
    document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDrawer(); });
    ["q", "f-site", "f-risk"].forEach((id) => $(id).addEventListener("input", renderMachines));
    $("sync").addEventListener("click", () => { load().catch((e) => toast(e.message, true)); });
    $("tok-create").addEventListener("click", async () => {
      try {
        const r = await api("/api/admin/tokens", { label: $("tok-label").value, days: Number($("tok-days").value), uses: Number($("tok-uses").value) });
        const box = clear($("token-once"));
        box.appendChild(el("div", "lbl", "Enrollment token. Copy it now: it is shown only once."));
        const r1 = el("div", "copy-row"); r1.append(el("code", "", r.token), copyButton(r.token)); box.appendChild(r1);
        box.appendChild(el("div", "lbl", "Server address"));
        const r2 = el("div", "copy-row"); r2.append(el("code", "", location.origin), copyButton(location.origin)); box.appendChild(r2);
        box.hidden = false; $("tok-label").value = ""; renderTokens();
      } catch (e) { toast(e.message, true); }
    });
    $("user-btn").addEventListener("click", async () => {
      if (!window.confirm("Sign out of AEGIS Admin?")) return;
      if (state.jury) { juryStore(null); } else if (state.clerk) { await state.clerk.signOut(); }
      location.reload();
    });
    $("jury-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      $("gate-error").hidden = true;
      try {
        const r = await api("/api/admin/jury", { code: $("jury-code").value });
        state.jury = r.token; juryStore(r.token); $("jury-code").value = "";
        signedIn();
      } catch (err) { gateError(err.message); }
    });
  }

  function gateError(msg) { const er = $("gate-error"); er.textContent = msg; er.hidden = false; }

  async function signedIn() {
    try { await load(); } catch (e) {
      if (state.jury) { state.jury = ""; juryStore(null); gateError(e.message); return; }
      if (e.status === 401 || e.status === 403) { $("gate-title").textContent = "Access denied"; $("gate-sub").textContent = "This account is not an administrator of this workspace. Ask an organization admin to give you the Admin role."; return; }
      gateError(e.message); return;
    }
    $("gate").hidden = true; $("shell").hidden = false;
    // Jury sessions are read-only: every control that changes something is hidden (the server refuses them too).
    document.body.classList.toggle("read-only", Boolean(state.jury));
    $("ro-badge").hidden = !state.jury;
    const u = (state.clerk && state.clerk.user) || {};
    const display = state.jury ? "Jury" : u.fullName || u.username || (u.primaryEmailAddress && u.primaryEmailAddress.emailAddress) || "Admin";
    $("user-name").textContent = display;
    $("avatar").textContent = display.split(/[\s@.]+/).filter(Boolean).map((w) => w[0]).join("").slice(0, 2).toUpperCase();
    show("overview");
    clearInterval(state.timer);
    state.timer = setInterval(() => { load().catch(() => {}); }, 60000);
  }

  async function start() {
    bind();
    let cfg;
    try { cfg = await (await fetch("/api/admin/config", { cache: "no-store" })).json(); } catch (e) { gateError("The admin server is unreachable."); return; }
    if (cfg.jury) {
      $("jury").hidden = false;
      const saved = juryStore();
      if (saved) { state.jury = saved; signedIn(); return; }
    }
    if (!cfg.ready) {
      if (cfg.jury) { $("gate-sub").textContent = "Administrator sign-in is not configured here. Jury members can enter with the access code."; return; }
      $("gate-title").textContent = "Sign-in unavailable"; $("gate-sub").textContent = cfg.problem || "Clerk is not configured on this server yet. See the admin setup guide."; return;
    }
    // Clerk Core 3: clerk-js 6 plus the separate @clerk/ui 1 bundle. Clerk refuses older majors as outdated.
    const base = `https://${cfg.frontend_api}/npm/`;
    const loadScript = (src, attrs) => new Promise((resolve, reject) => {
      const s = document.createElement("script");
      s.src = src; s.async = true; s.crossOrigin = "anonymous";
      for (const [k, v] of Object.entries(attrs || {})) s.setAttribute(k, v);
      s.addEventListener("load", resolve);
      s.addEventListener("error", () => reject(new Error("unreachable")));
      document.head.appendChild(s);
    });
    try {
      await loadScript(base + "@clerk/ui@1/dist/ui.browser.js");
      await loadScript(base + "@clerk/clerk-js@6/dist/clerk.browser.js", { "data-clerk-publishable-key": cfg.publishable_key });
    } catch (e) { gateError("Sign-in service unreachable. Check your connection."); return; }
    state.clerk = window.Clerk;
    if (!state.clerk || !window.__internal_ClerkUICtor) { gateError("Sign-in could not start. Try again."); return; }
    try {
      await state.clerk.load({
        ui: { ClerkUI: window.__internal_ClerkUICtor },
        telemetry: false,
        appearance: {
          variables: { colorBackground: "#1c1c1c", colorForeground: "#ededed", colorMutedForeground: "#a8a8a8", colorPrimary: "#ededed", colorPrimaryForeground: "#161616", colorInput: "#161616", colorInputForeground: "#ededed", colorNeutral: "#ededed", borderRadius: "10px" },
        },
      });
    } catch (e) { gateError("Sign-in could not start. Try again."); return; }
    if (state.clerk.user && state.clerk.session) { signedIn(); return; }
    state.clerk.mountSignIn($("clerk"), { forceRedirectUrl: location.href });
    state.clerk.addListener(({ session }) => { if (session && $("shell").hidden) signedIn(); });
  }
  document.addEventListener("DOMContentLoaded", start);
})();
