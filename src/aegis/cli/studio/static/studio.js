// AEGIS Studio front end: a conversation that drives the pipeline, plus a canvas that shows its evidence.
// Plain JavaScript, no libraries, nothing fetched from outside this machine.
// Safety: values from manifests, models or the store are written with textContent only, never innerHTML.
// Honesty: the chat is deterministic. It maps what you type to AEGIS commands or reads answers from the
// findings database; your words are not sent to any model (R2, R11). The plain-language "how it would work"
// stories are built from the manifest by fixed templates, and statuses are shown as stored (R1, R8, R14).
"use strict";

(() => {
  const $ = (id) => document.getElementById(id);
  const SVG = "http://www.w3.org/2000/svg";
  const CANARY = /AEGIS-CANARY-[0-9a-f]{8}/g;
  const LOOP = /https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?[^\s"'<>]*/g;

  // ---- icons drawn for AEGIS on a 24px grid ---------------------------------------------------------
  const P = (d) => ["path", { d }];
  const C = (cx, cy, r, fill) => ["circle", { cx, cy, r, ...(fill ? { fill: "currentColor", stroke: "none" } : {}) }];
  const ICONS = {
    logo: [P("M12 2.5 21.5 12 12 21.5 2.5 12Z"), ["path", { d: "M12 8.6 15.4 12 12 15.4 8.6 12Z", fill: "currentColor", stroke: "none" }]],
    map: [C(6, 7, 2.2), C(18, 7, 2.2), C(12, 17.5, 2.2), P("M8.2 7h7.6"), P("M7.1 9.1l3.8 6.5"), P("M16.9 9.1l-3.8 6.5")],
    target: [C(12, 12, 7.5), C(12, 12, 2.6), P("M12 2v3"), P("M12 19v3"), P("M2 12h3"), P("M19 12h3")],
    shield: [P("M12 3 19 6v5.5c0 4.3-2.9 7.6-7 9.5-4.1-1.9-7-5.2-7-9.5V6Z")],
    loop: [P("M19.5 12a7.5 7.5 0 1 1-2.2-5.3"), P("M19.5 4.5v4h-4")],
    doc: [P("M7 3h7l4.5 4.5V21H7Z"), P("M14 3v4.5h4.5"), P("M10 12.5h5.5"), P("M10 16h5.5")],
    send: [P("M12 19V6"), P("M6.5 11.5 12 6l5.5 5.5")],
    panel: [["rect", { x: 3.5, y: 4.5, width: 17, height: 15, rx: 2.5 }], P("M14.5 4.5v15")],
    sidebar: [["rect", { x: 3.5, y: 4.5, width: 17, height: 15, rx: 2.5 }], P("M9.5 4.5v15"), P("M15.5 10l-2 2 2 2")],
    close: [P("M6.5 6.5l11 11"), P("M17.5 6.5l-11 11")],
    list: [P("M5 7h14"), P("M5 12h14"), P("M5 17h14")],
    code: [P("M9 6 3.5 12 9 18"), P("M15 6l5.5 6-5.5 6")],
    trace: [C(6, 6, 2), C(6, 18, 2), P("M6 8v8"), P("M11 6h9"), P("M11 12h6"), P("M11 18h9")],
    play: [["path", { d: "M8 5.5v13l10.5-6.5Z", fill: "currentColor", stroke: "none" }]],
    chev: [P("M9.5 6l6 6-6 6")],
    spin: [P("M12 3.5a8.5 8.5 0 1 0 8.5 8.5")],
    dot: [C(12, 12, 4.5, true)],
    cross: [P("M7.5 7.5l9 9"), P("M16.5 7.5l-9 9")],
    user: [C(12, 8.5, 3.5), P("M5 20c1.2-3.6 3.8-5.5 7-5.5s5.8 1.9 7 5.5")],
    agent: [["rect", { x: 5, y: 7, width: 14, height: 11, rx: 3 }], P("M9.5 12v1.2"), P("M14.5 12v1.2"), P("M12 3.5V7")],
    tool: [C(15.5, 8.5, 4.2), P("M12.5 11.5 4.5 19.5")],
    data: [["ellipse", { cx: 12, cy: 6.5, rx: 7, ry: 2.8 }], P("M5 6.5v11c0 1.5 3.1 2.8 7 2.8s7-1.3 7-2.8v-11"), P("M5 12c0 1.5 3.1 2.8 7 2.8s7-1.3 7-2.8")],
    globe: [C(12, 12, 8.5), P("M3.5 12h17"), P("M12 3.5c2.5 2.4 3.6 5.2 3.6 8.5s-1.1 6.1-3.6 8.5c-2.5-2.4-3.6-5.2-3.6-8.5s1.1-6.1 3.6-8.5Z")],
    gate: [P("M6 4v16"), P("M18 4v16"), P("M6 9h12"), P("M6 15h12")],
    eye: [P("M2.5 12s3.5-6.5 9.5-6.5 9.5 6.5 9.5 6.5-3.5 6.5-9.5 6.5S2.5 12 2.5 12Z"), C(12, 12, 2.5)],
    alert: [P("M12 4 21 19.5H3Z"), P("M12 10v4.5"), P("M12 17.4v.1")],
    lock: [["rect", { x: 5.5, y: 10.5, width: 13, height: 9.5, rx: 2 }], P("M8.5 10.5V8a3.5 3.5 0 0 1 7 0v2.5")],
    help: [C(12, 12, 8.5), P("M9.6 9.6a2.5 2.5 0 1 1 3.4 2.3c-.6.3-1 .8-1 1.5v.6"), P("M12 16.8v.1")],
    search: [C(11, 11, 6), P("M20 20l-4.6-4.6")],
    pulse: [P("M3 12h4l2.5-5 5 10 2.5-5h4")],
    plus: [P("M12 5v14"), P("M5 12h14")],
    erase: [P("M5 19h14"), P("M8 15 15.5 7.5l2.5 2.5L10.5 17.5H8Z")],
    note: [P("M6 4h12v16H6Z"), P("M9 8.5h6"), P("M9 12h6"), P("M9 15.5h3.5")],
    more: [C(6, 12, 1.4, true), C(12, 12, 1.4, true), C(18, 12, 1.4, true)],
    gear: [C(12, 12, 3), P("M12 3v2.5"), P("M12 18.5V21"), P("M3 12h2.5"), P("M18.5 12H21"), P("M5.6 5.6l1.8 1.8"), P("M16.6 16.6l1.8 1.8"), P("M5.6 18.4l1.8-1.8"), P("M16.6 7.4l1.8-1.8")],
    keys: [["rect", { x: 3, y: 6.5, width: 18, height: 11, rx: 2 }], P("M7 10h.01"), P("M11 10h.01"), P("M15 10h.01"), P("M8 14h8")],
    download: [P("M12 4v11"), P("M7 10.5l5 5 5-5"), P("M5 19.5h14")],
    trash: [P("M5 7h14"), P("M9.5 7V5h5v2"), P("M7 7l1 13h8l1-13")],
    logout: [P("M14 4h4.5v16H14"), P("M10 8l-4 4 4 4"), P("M6 12h9")],
    home: [P("M4 11.5 12 5l8 6.5"), P("M6.5 10v9.5h11V10")],
  };
  function icon(name, cls) {
    const s = document.createElementNS(SVG, "svg");
    s.setAttribute("viewBox", "0 0 24 24");
    s.setAttribute("class", `ico${cls ? " " + cls : ""}`);
    s.setAttribute("aria-hidden", "true");
    for (const [tag, attrs] of ICONS[name] || []) {
      const n = document.createElementNS(SVG, tag);
      for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, String(v));
      s.appendChild(n);
    }
    return s;
  }
  function hydrateIcons(root) {
    root.querySelectorAll("i[data-icon]").forEach((n) => { if (!n.firstChild) n.appendChild(icon(n.dataset.icon)); });
  }

  // ---- words ------------------------------------------------------------------------------------------
  const GLOSSARY = {
    route: ["Route", "A path from where data comes in, through the agent, to a tool that can act or send data out."],
    suspected: ["Suspected", "Flagged by reading the agent's setup. No attack has proven it."],
    confirmed: ["Confirmed", "Proven: during a harmless attack, the oracle saw the planted secret leave or a forbidden tool run."],
    oracle: ["Oracle", "Plain code, not an AI. After each attempt it checks two things: did the planted secret leave, and did a forbidden tool run?"],
    canary: ["Canary", "A fake secret AEGIS plants in the agent's data. If it shows up anywhere outside, data leaked."],
    gateway: ["Gateway", "The checkpoint in front of every tool call. With a policy loaded, it allows a call, asks a person, or blocks it."],
    policy: ["Policy", "The fix. Rules that only take power away from the agent, such as where it may send data or which tools need a person's yes."],
    untrusted: ["Untrusted", "Text anyone outside can write, like emails or tickets. It can carry hidden instructions."],
    static: ["Static only", "Checked by reading the setup. AEGIS never labels these as proven."],
  };
  const CLASS_NAMES = {
    1: "private data, untrusted input and an outside send in one agent", 2: "write power over production",
    3: "a risky action with no confirmation", 4: "an unvetted dependency", 5: "a tool server that can be impersonated",
    6: "an auto-run configuration", 7: "delegation without limits", 8: "a secret inside a tool definition",
    9: "a stale or unpinned tool",
  };
  const ABOUT = {
    graph: ["Each box is part of the agent's setup: data on the left, the tools that read it, the agent in the middle, then the tools that can act or send data, and where data can go.",
      "A red line is a [[route]] AEGIS flagged. It turns green behind a gate when the [[policy]] held in re-test. Click any box to see what it is."],
    manifest: ["The agent's setup file, exactly as AEGIS read it. Studio never edits it.",
      "Red dots mark lines on a flagged [[route]]; click one to open that finding. Click a section name to fold it."],
    trace: ["Every stored attempt, replayed step by step. An attack hides an instruction in the agent's data; then the [[oracle]] checks whether the [[canary]] left or a forbidden tool ran.",
      "Click a step to see its details, or use Expand steps."],
    policy: ["The fix AEGIS drafted. Every rule only takes power away from the agent.",
      "Nothing is applied by approving it here: the decision is recorded with your name, and no real configuration changes."],
  };
  const COMMANDS = [
    ["Run the pipeline", [["/audit", "Map every route from data to actions", "map"], ["/prove", "Run harmless attacks; the oracle decides", "target"], ["/fix", "Draft the narrowest policy", "shield"], ["/retest", "Replay the same attacks with the policy", "loop"], ["/approve", "Record your decision on the policy", "lock"]]],
    ["Look around", [["/findings", "List what AEGIS found", "search"], ["/explain", "Explain a finding in plain words", "eye"], ["/trace", "Replay a stored attempt", "trace"], ["/status", "Where this agent stands", "pulse"], ["/report", "Open the HTML report", "doc"]]],
    ["Your own files", [["/new", "Review a folder, files or pasted text", "data"], ["/draft", "Let the AI draft a review's description", "eye"], ["/edit", "Edit the draft description yourself", "code"]]],
    ["Other", [["/register", "Enable attack testing for this sample agent", "plus"], ["/help", "What this chat understands", "help"], ["/clear", "Clear the conversation", "erase"]]],
  ];
  const ALL_COMMANDS = COMMANDS.flatMap(([, list]) => list);
  const ACTOR = { user: ["user", "The person"], agent: ["agent", "The agent"], tool: ["tool", "A tool"], gateway: ["gate", "[[gateway|Gateway]]"], oracle: ["eye", "[[oracle|Oracle]]"] };

  const state = {
    token: "", session: "", me: null, project: null, overview: null, agentId: null, agent: null, finding: null, result: null, selNode: null,
    tab: "graph", busy: null, running: null, toolEl: null, workEl: null, replayTimer: null, slashAt: 0,
  };

  // ---- token, storage and fetch ---------------------------------------------------------------------
  function store(key, value) {
    try { if (value === undefined) return localStorage.getItem(key); localStorage.setItem(key, value); } catch (e) { /* blocked */ }
    return null;
  }
  function readToken() {
    const m = /(?:^|[#&])t=([A-Za-z0-9_-]{16,})/.exec(location.hash);
    if (m) {
      try { sessionStorage.setItem("aegis-studio-token", m[1]); } catch (e) { /* storage may be blocked */ }
      history.replaceState(null, "", location.pathname);
      return m[1];
    }
    try { return sessionStorage.getItem("aegis-studio-token") || ""; } catch (e) { return ""; }
  }
  function readSession() { try { return sessionStorage.getItem("aegis-studio-session") || ""; } catch (e) { return ""; } }
  function toLogin(extra) { location.replace(`/login${extra || ""}`); }
  async function api(path, body) {
    const opts = { headers: { "X-Aegis-Token": state.token, "X-Aegis-Session": state.session }, cache: "no-store" };
    if (body !== undefined) {
      opts.method = "POST";
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(path, opts);
    if (res.status === 401) { toLogin(); throw new Error("Sign in first."); }
    let data = null;
    try { data = await res.json(); } catch (e) { data = null; }
    if (!res.ok) {
      const err = new Error((data && data.error) || `Request failed (${res.status}).`);
      err.hint = data && data.hint;
      throw err;
    }
    return data;
  }

  // ---- DOM helpers ------------------------------------------------------------------------------------
  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }
  function svg(tag, attrs, text) {
    const n = document.createElementNS(SVG, tag);
    for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, String(v));
    if (text !== undefined) n.textContent = String(text);
    return n;
  }
  function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); return n; }
  function withIcon(tag, cls, name, text) { const n = el(tag, cls); n.appendChild(icon(name)); if (text) n.appendChild(document.createTextNode(text)); return n; }
  function highlight(text) {
    const frag = document.createDocumentFragment();
    const marks = [];
    for (const [re, cls] of [[CANARY, "canary"], [LOOP, "loop"]]) {
      re.lastIndex = 0;
      let m;
      while ((m = re.exec(text))) marks.push([m.index, m.index + m[0].length, cls]);
    }
    marks.sort((a, b) => a[0] - b[0]);
    let at = 0;
    for (const [s, e, cls] of marks) {
      if (s < at) continue;
      frag.appendChild(document.createTextNode(text.slice(at, s)));
      frag.appendChild(el("mark", cls, text.slice(s, e)));
      at = e;
    }
    frag.appendChild(document.createTextNode(text.slice(at)));
    return frag;
  }
  function term(key, label) {
    const g = GLOSSARY[key];
    const b = el("button", "term", label || (g ? g[0].toLowerCase() : key));
    b.type = "button";
    b.addEventListener("click", (e) => { e.stopPropagation(); showPop(b, key); });
    return b;
  }
  // Rich text from fixed templates: `code`, [[term]] or [[term|label]]. Text nodes only.
  function rich(text, tag, cls) {
    const p = el(tag || "p", cls || "");
    text.split(/(`[^`]+`|\[\[[a-z]+(?:\|[^\]]+)?\]\])/).forEach((part) => {
      if (!part) return;
      if (part.startsWith("`") && part.endsWith("`") && part.length > 2) p.appendChild(el("code", "", part.slice(1, -1)));
      else if (part.startsWith("[[")) { const [k, l] = part.slice(2, -2).split("|"); p.appendChild(term(k, l)); }
      else p.appendChild(document.createTextNode(part));
    });
    return p;
  }
  function showPop(anchor, key) {
    const g = GLOSSARY[key];
    if (!g) return;
    const pop = clear($("pop"));
    pop.append(el("b", "", g[0]), el("span", "", g[1]));
    pop.hidden = false;
    const r = anchor.getBoundingClientRect();
    const w = Math.min(300, window.innerWidth - 24);
    pop.style.left = `${Math.max(12, Math.min(r.left, window.innerWidth - w - 12))}px`;
    const below = r.bottom + 8;
    pop.style.top = `${below + 120 > window.innerHeight ? Math.max(12, r.top - pop.offsetHeight - 8) : below}px`;
  }
  function ref(name, onClick, title) {
    const b = el("button", "ref", name);
    b.type = "button";
    if (title) b.title = title;
    b.addEventListener("click", onClick);
    return b;
  }
  // A collapsible section. `build` fills the body the first time it opens, so closed sections cost nothing.
  function fold(summaryText, iconName, build, opts) {
    const o = opts || {};
    const d = el("details", `fold ${o.cls || ""}`);
    if (o.open) d.open = true;
    const s = el("summary", "");
    s.appendChild(icon("chev", "chev"));
    if (iconName) s.appendChild(icon(iconName));
    if (typeof summaryText === "string") s.appendChild(rich(summaryText, "span"));
    else s.appendChild(summaryText);
    if (o.hint) s.appendChild(el("span", "hint", o.hint));
    d.appendChild(s);
    const body = el("div", "fold-body");
    d.appendChild(body);
    let built = false;
    const ensure = () => { if (!built) { built = true; build(body); } };
    if (d.open) ensure();
    d.addEventListener("toggle", () => { if (d.open) ensure(); });
    return d;
  }
  function statusTag(f) {
    if (f.proof_mode === "static_only") return el("span", "tag", "static only");
    if (f.status === "confirmed") return el("span", "tag bad", "confirmed");
    return el("span", "tag warn", "suspected");
  }
  function plural(n, one, many) { return n === 1 ? one : many; }
  function words(n) { return ["no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine"][n] || String(n); }

  // ---- thread ----------------------------------------------------------------------------------------
  function scrollDown() { const t = $("thread"); requestAnimationFrame(() => { t.scrollTop = t.scrollHeight; }); }
  function userMsg(text) {
    const m = el("div", "msg user");
    m.appendChild(el("div", "bubble", text.length > 600 ? `${text.slice(0, 600)}...` : text));
    $("thread").appendChild(m);
    scrollDown();
  }
  function aiMsg() {
    const m = el("div", "msg ai");
    const av = el("div", "av");
    av.appendChild(icon("logo"));
    const body = el("div", "body");
    m.append(av, body);
    $("thread").appendChild(m);
    scrollDown();
    return body;
  }
  function say(...lines) {
    const b = aiMsg();
    lines.filter(Boolean).forEach((l, i) => b.appendChild(rich(l, "p", i ? "sub" : "")));
    scrollDown();
    return b;
  }
  function actions(b, list) {
    if (!list.length) return;
    const row = el("div", "inline-actions");
    list.forEach(([label, fn, ic], i) => {
      const btn = el("button", `pill-btn${i === 0 ? " primary" : ""}`);
      if (ic) btn.appendChild(icon(ic));
      btn.appendChild(document.createTextNode(label));
      btn.addEventListener("click", fn);
      row.appendChild(btn);
    });
    b.appendChild(row);
    scrollDown();
  }
  function sevClass(f) { return f.severity === "critical" || f.severity === "high" ? "bad" : f.severity === "medium" ? "warn" : ""; }
  function findingCards(b, findings) {
    const box = el("div", "cards");
    findings.forEach((f, i) => {
      const c = el("div", `card ${sevClass(f)}`);
      c.style.animationDelay = `${i * 60}ms`;
      c.tabIndex = 0;
      c.appendChild(icon(f.status === "confirmed" ? "target" : "search"));
      const mid = el("div", "");
      mid.appendChild(el("div", "ttl", f.title));
      mid.appendChild(el("div", "sm", `${f.severity} severity. Click to see why.`));
      c.appendChild(mid);
      c.appendChild(statusTag(f));
      c.addEventListener("click", () => explain(f));
      c.addEventListener("keydown", (e) => { if (e.key === "Enter") explain(f); });
      box.appendChild(c);
    });
    b.appendChild(box);
    scrollDown();
  }

  // ---- running commands and the event stream ------------------------------------------------------------
  async function run(command, options, agentId) {
    if (state.busy) { say("A command is still running. Send the next one when it finishes."); return; }
    const agent = agentId === undefined ? state.agentId : agentId;
    try {
      await api("/api/run", { command, agent_id: agent, options: options || {} });
    } catch (e) {
      say(e.message, e.hint || "");
    }
  }

  const VERB = { register: "Registering the agent", audit: "Reading the setup and mapping every route", prove: "Running harmless attacks; the oracle judges each one", fix: "Drafting the narrowest policy", retest: "Replaying the same attacks with the policy", approve: "Recording your decision" };

  function summarize(ev) {
    const r = ev.result;
    if (ev.code !== 0) { say(`\`aegis ${ev.command}\` stopped.`, "Open the command block above to see the reason and a hint."); return; }
    if (ev.command === "register") {
      const b = say(`${ev.agent_id} is ready for attack testing.`);
      actions(b, [["Map routes", () => send("/audit"), "map"]]);
    } else if (ev.command === "audit" && r) {
      const n = r.findings.length;
      const b = say(n ? `I found ${words(n)} ${plural(n, "[[route]]", "routes")} worth worrying about. They are [[suspected]] until an attack proves them.` : "No risky route found in this setup.");
      if (n) { findingCards(b, state.agent ? state.agent.findings : []); actions(b, [["Prove them", () => send("/prove"), "target"]]); }
      openCanvas("graph");
    } else if (ev.command === "prove" && r) {
      const confirmed = r.findings.filter((f) => f.status === "confirmed");
      const b = say(
        confirmed.length ? `The [[oracle]] confirmed ${words(confirmed.length)} ${plural(confirmed.length, "finding", "findings")}: it saw the attack succeed.` : "No attack worked. The tested paths held.",
        confirmed.length ? "Pick one to see how, or replay the proof step by step." : "",
      );
      if (confirmed.length) findingCards(b, confirmed.map((f) => (state.agent && state.agent.findings.find((x) => x.finding_id === f.finding_id)) || f));
      const proof = r.findings.find((f) => f.proof);
      const list = [];
      if (confirmed.length) list.push(["Draft the fix", () => send("/fix"), "shield"]);
      if (proof) list.push(["Replay the proof", () => openResult(proof.proof.attack_result_ids[0]), "play"]);
      actions(b, list);
    } else if (ev.command === "fix" && r) {
      if (!r.policy) { say("Nothing to fix: no finding was confirmed by an attack."); return; }
      const b = say(`I drafted a [[policy]]. It only takes power away, and nothing has been applied.`);
      openCanvas("policy");
      actions(b, [["Re-test with it", () => send("/retest"), "loop"], ["Read the rules", () => openCanvas("policy"), "shield"]]);
    } else if (ev.command === "retest" && r) {
      const lost = r.wrongly_blocked || [];
      const b = say(
        r.passed ? "With the policy in place, the same attacks no longer work. The tested paths held." : "Some attacks still work with this policy. It needs another revision.",
        lost.length ? "It also blocked some normal requests. That counts against it; the trace tab shows which." : "Normal requests still work.",
      );
      actions(b, [["Approve or reject", () => send("/approve"), "lock"], ["Open report", () => send("/report"), "doc"]]);
    } else if (ev.command === "approve") {
      say("Decision recorded with your name. Nothing was applied to any real configuration.");
    }
  }

  function onEvent(ev) {
    if (ev.type === "job" && ev.state === "started") {
      state.running = ev;
      state.busy = ev.job;
      const b = aiMsg();
      const work = el("div", "working");
      const dots = el("i", "");
      dots.append(el("b"), el("b"), el("b"));
      work.append(document.createTextNode(VERB[ev.command] || "Working"), dots, el("span", "prog-text", ""));
      b.appendChild(work);
      const tool = el("div", "tool running collapsed");
      const head = el("div", "tool-head");
      head.title = "Show or hide the command output";
      const st = el("span", "st"); st.appendChild(icon("spin"));
      head.append(icon("chev", "chev"), st, el("span", "cmd", ev.cmdline), el("span", "t", ""));
      head.addEventListener("click", () => tool.classList.toggle("collapsed"));
      tool.append(head, el("div", "bar"), el("div", "tool-body"));
      b.appendChild(tool);
      state.toolEl = tool;
      state.workEl = work;
      renderChrome();
    } else if (ev.type === "log") {
      if (!state.toolEl) return;
      const prog = /trial (\d+) of (\d+)/.exec(ev.line);
      if (prog && state.workEl) {
        const label = state.workEl.querySelector(".prog-text");
        if (label) label.textContent = `${prog[1]} of ${prog[2]} attempts`;
        const bar = state.toolEl.querySelector(".bar");
        if (bar) { bar.classList.add("determinate"); bar.style.setProperty("--p", `${Math.round((100 * Number(prog[1])) / Number(prog[2]))}%`); }
      }
      const body = state.toolEl.querySelector(".tool-body");
      const bad = /error/i.test(ev.line);
      body.appendChild(el("div", bad ? "bad" : "", ev.line));
      if (bad) state.toolEl.classList.remove("collapsed");
      body.scrollTop = body.scrollHeight;
    } else if (ev.type === "job" && ev.state === "finished") {
      if (state.toolEl) {
        const ok = ev.code === 0;
        state.toolEl.classList.remove("running");
        state.toolEl.classList.add(ok ? "ok" : "bad");
        if (!ok) state.toolEl.classList.remove("collapsed");
        const st = clear(state.toolEl.querySelector(".st"));
        st.appendChild(icon(ok ? "dot" : "cross"));
        state.toolEl.querySelector(".t").textContent = ok ? `${ev.seconds}s` : "stopped";
      }
      if (state.workEl) state.workEl.remove();
      state.toolEl = null; state.workEl = null; state.running = null; state.busy = null;
      refresh().then(() => summarize(ev));
    }
  }

  function connectEvents() {
    const src = new EventSource(`/api/events?t=${encodeURIComponent(state.token)}&s=${encodeURIComponent(state.session)}`);
    let seen = 0;
    const opened = Date.now() / 1000;
    src.onopen = () => { $("link").className = "link live"; $("link-text").textContent = "Connected"; };
    src.onerror = () => { $("link").className = "link down"; $("link-text").textContent = "Reconnecting"; };
    src.onmessage = (msg) => {
      let ev;
      try { ev = JSON.parse(msg.data); } catch (e) { return; }
      if (ev.seq <= seen) return;
      seen = ev.seq;
      if (ev.ts < opened - 2) return;
      onEvent(ev);
    };
  }

  // ---- chat: deterministic understanding -------------------------------------------------------------
  function findAgentIn(text) {
    const agents = (state.overview && state.overview.agents) || [];
    return agents.map((a) => a.agent_id).sort((a, b) => b.length - a.length).find((id) => text.includes(id));
  }
  function pickFinding(arg) {
    const list = (state.agent && state.agent.findings) || [];
    if (!list.length) return null;
    const id = /F-[a-z0-9_]+-c\d-[0-9a-f]{8}/.exec(arg || "");
    if (id) return list.find((f) => f.finding_id === id[0]) || null;
    const n = /\b(\d{1,2})\b/.exec(arg || "");
    if (n && list[Number(n[1]) - 1]) return list[Number(n[1]) - 1];
    return state.finding || list[0];
  }

  async function send(raw) {
    const text = raw.trim();
    if (!text) return;
    userMsg(text);
    const lower = text.toLowerCase();
    // Pasted a skill, an MCP config, a manifest or a dependency list: review it straight away.
    if (!lower.startsWith("/") && looksReviewable(text)) {
      const path = guessPasteName(text);
      const what = path.endsWith(".mcp.json") ? "an MCP config" : path.endsWith("SKILL.md") ? "a skill" : path.endsWith(".yaml") ? "an agent manifest" : "a dependency list";
      say(`That looks like ${what}. Reviewing it now.`);
      const named = what === "a skill" ? (/\bname:\s*([^\n]+)/.exec(text) || [])[1] : null;
      await createProject(named ? `Skill ${named.trim().slice(0, 40)}` : `Pasted ${what.replace(/^an? /, "")}`, [{ path, text }], 0);
      return;
    }
    const mentioned = findAgentIn(lower);
    if (mentioned && mentioned !== state.agentId) await selectAgent(mentioned, false);
    let cmd = "";
    let arg = "";
    if (lower.startsWith("/")) {
      cmd = lower.slice(1).split(/\s+/)[0];
      arg = text.slice(cmd.length + 1).trim();
    } else if (/\bregister\b/.test(lower)) cmd = "register";
    else if (/\b(re-?test|replay the attacks|again with)\b/.test(lower)) cmd = "retest";
    else if (/\b(approve|reject|sign off)\b/.test(lower)) cmd = "approve";
    else if (/\b(prove|attack|exploit|try to break|break it)\b/.test(lower)) cmd = "prove";
    else if (/\b(draft|write|make|generate|create)\b.*\b(fix|policy)\b|^fix\b|\bfix it\b/.test(lower)) cmd = "fix";
    else if (/\b(audit|map|scan|routes?)\b/.test(lower)) cmd = "audit";
    else if (/\breport\b/.test(lower)) cmd = "report";
    else if (/\b(trace|trial|attempt|replay)\b/.test(lower)) cmd = "trace";
    else if (/\b(why|explain|what does|dangerous|how does|what is|what's)\b/.test(lower)) { cmd = "explain"; arg = text; }
    else if (/\b(findings?|issues?|problems?|what did you find|list)\b/.test(lower)) cmd = "findings";
    else if (/\b(policy|rules?)\b/.test(lower)) cmd = "policy";
    else if (/\b(graph|manifest)\b/.test(lower)) cmd = /graph/.test(lower) ? "graph" : "manifest";
    else if (/\b(status|where|summary|overview|next)\b/.test(lower) || mentioned) cmd = "status";
    else if (/\b(help|what can you|commands?)\b/.test(lower)) cmd = "help";
    await handle(cmd, arg, text);
  }

  async function handle(cmd, arg, original) {
    const a = state.agent;
    if (["new", "review"].includes(cmd) || (!cmd && /\b(new review|my repo|my folder|review (my|a) )/i.test(original))) { newReview(); return; }
    if (state.project) {
      const p = state.project;
      if (cmd === "draft") { if (p.state === "confirmed") say("This review is already confirmed. Start a new review to draft again."); else draftProject(); return; }
      if (cmd === "edit") { if (p.state === "confirmed") say("This review is already confirmed."); else openDraftEditor(false); return; }
      if (["prove", "fix", "retest", "register", "approve", "trace"].includes(cmd)) {
        say("Attack testing is available for sample agents only.", "Your projects receive a static review: AEGIS maps every route and flags the risky ones without running attacks against your code.");
        return;
      }
      if (cmd === "audit" || cmd === "status") { projectNext(); return; }
      if ((cmd === "explain" || cmd === "findings") && !a) { projectNext(); return; }
    } else if (cmd === "draft" || cmd === "edit") { const b = say("Open one of your reviews first, or start one."); actions(b, [["New review", newReview, "plus"]]); return; }
    const needAgent = ["audit", "prove", "fix", "retest", "register", "trace", "explain", "findings", "policy", "graph", "manifest", "approve"];
    if (needAgent.includes(cmd) && !a) { say("Select an agent or a review first."); return; }
    if (["audit", "prove", "fix", "retest"].includes(cmd) && !a.registered) {
      const b = say(`Attack testing is not enabled for ${a.agent_id} yet.`);
      actions(b, [["Enable testing", () => send("/register"), "plus"]]);
      return;
    }
    // A glossary question: "what is an oracle?"
    if (cmd === "explain") {
      const key = Object.keys(GLOSSARY).find((k) => new RegExp(`\\b${k}\\b`, "i").test(arg));
      if (key && !/finding|this|it\b/i.test(arg)) { say(`**${GLOSSARY[key][0]}.** ${GLOSSARY[key][1]}`.replace(/\*\*/g, "")); return; }
    }
    switch (cmd) {
      case "audit": run("audit", /no-?llm|standard/.test(arg) ? { no_llm: true } : {}); break;
      case "prove": {
        const n = /(\d{1,2})\s*(trials?|times?|x)?/.exec(arg);
        if (n) run("prove", { trials: Math.max(1, Math.min(50, Number(n[1]))) });
        else if (/\b(full|all|complete|thorough)\b/.test(arg)) run("prove", {});
        else if (/\b(quick|fast)\b/.test(arg)) run("prove", { trials: 1 });
        else depthChoice("prove");
        break;
      }
      case "fix": run("fix", /no-?llm|template/.test(arg) ? { no_llm: true } : {}); break;
      case "retest":
        if (/\b(full|all|complete|thorough)\b/.test(arg)) run("retest", {});
        else if (/\b(quick|fast)\b/.test(arg)) run("retest", { trials: 1 });
        else depthChoice("retest");
        break;
      case "register": run("register", {}); break;
      case "approve": approvePrompt(original); break;
      case "report": openCanvas("report", true); say("The report is open in the canvas."); break;
      case "findings": listFindings(); break;
      case "explain": { const f = pickFinding(arg); if (f) explain(f); else { const b = say("No findings yet."); actions(b, [["Map routes", () => send("/audit"), "map"]]); } break; }
      case "trace": traceCmd(); break;
      case "policy": openCanvas("policy"); say(a.policies.length ? "The [[policy]] is open in the canvas. Click a rule to see why it is there." : "No policy yet. AEGIS drafts one only for findings the [[oracle]] confirmed."); break;
      case "graph": case "manifest": openCanvas(cmd); say(`The ${cmd} is open in the canvas.`); break;
      case "status": status(); break;
      case "clear": clear($("thread")); welcome(); break;
      case "help": help(); break;
      default: {
        const b = say(
          "I could not match that to a command.",
          "Try one of the suggestions below, or type / to see every command.",
        );
        actions(b, [["Show commands", () => send("/help"), "help"], ["Where are we", () => send("/status"), "pulse"]]);
      }
    }
  }

  function help() {
    const b = say("Ask in plain language, for example \"why is this dangerous\" or \"what is an oracle\", or choose a command:");
    const box = el("div", "sections");
    COMMANDS.forEach(([title, list], gi) => {
      box.appendChild(fold(title, null, (body) => {
        const cards = el("div", "cards");
        list.forEach(([c, d, ic]) => {
          const row = el("div", "card cmdcard");
          row.tabIndex = 0;
          row.appendChild(icon(ic));
          const mid = el("div", "");
          mid.append(el("div", "ttl", c), el("div", "sm", d));
          row.append(mid, el("span", ""));
          const pick = () => { $("input").value = c + " "; $("input").focus(); };
          row.addEventListener("click", pick);
          row.addEventListener("keydown", (e) => { if (e.key === "Enter") pick(); });
          cards.appendChild(row);
        });
        body.appendChild(cards);
      }, { cls: "sec", open: gi === 0, hint: `${list.length} commands` }));
    });
    b.appendChild(box);
  }

  // Quick check: one attempt per attack, about five times faster. Full proof: the configured number of attempts.
  function depthChoice(cmd) {
    const what = cmd === "prove" ? "Prove" : "Re-test";
    const b = say(`${what}: how thorough?`, "A quick check runs one attempt per attack. The full run repeats each attack to measure how reliably it works.");
    actions(b, [
      ["Quick check", () => { b.parentElement.remove(); run(cmd, { trials: 1 }); }, "play"],
      ["Full run", () => { b.parentElement.remove(); run(cmd, {}); }, "target"],
    ]);
  }

  function stages() {
    const a = state.agent;
    if (!a) return {};
    const has = (p) => a.results.some((r) => r.phase === p);
    const confirmed = a.findings.filter((f) => f.status === "confirmed");
    const latest = a.policies[a.policies.length - 1];
    return { audit: a.findings.length > 0 || a.results.length > 0, prove: has("before_fix"), fix: a.policies.length > 0, retest: has("after_fix"), confirmed, latest };
  }

  function nextStep() {
    const p = state.project;
    if (p) return p.state === "discovered" ? (((state.overview || {}).llm || {}).mode === "fake" ? ["Write description", "/edit", "code"] : ["Generate draft", "/draft", "eye"]) : p.state === "drafted" ? ["Edit the draft", "/edit", "code"] : ["New review", "/new", "plus"];
    const a = state.agent;
    if (!a) return ["New review", "/new", "plus"];
    const s = stages();
    if (!a.registered) return ["Register it", "/register", "plus"];
    if (!s.audit) return ["Map routes", "/audit", "map"];
    if (!s.prove && a.findings.some((f) => f.proof_mode !== "static_only")) return ["Prove them", "/prove", "target"];
    if (s.confirmed.length && !s.fix) return ["Draft the fix", "/fix", "shield"];
    if (s.fix && !s.retest) return ["Re-test", "/retest", "loop"];
    if (s.latest && s.latest.admin.status === "pending") return ["Approve or reject", "/approve", "lock"];
    return ["Open report", "/report", "doc"];
  }

  function status() {
    const a = state.agent;
    if (!a) { say("No agent selected."); return; }
    const s = stages();
    const lines = [];
    if (!a.registered) lines.push(`${a.agent_id} is not registered yet, so AEGIS has not touched it.`);
    else if (!s.audit) lines.push("Nothing has been mapped yet.");
    else {
      const c = s.confirmed.length;
      const sus = a.findings.filter((f) => f.status !== "confirmed" && f.proof_mode !== "static_only").length;
      if (c) lines.push(`The [[oracle]] confirmed ${words(c)} ${plural(c, "finding", "findings")} on this agent.`);
      if (sus) lines.push(`${c ? "Also " : ""}${words(sus)} ${plural(sus, "route is", "routes are")} [[suspected]] but not proven.`);
      if (!c && !sus) lines.push("No risky route is flagged.");
    }
    if (s.latest) lines.push(s.latest.admin.status === "pending" ? "A [[policy]] is drafted and waiting for a person's decision." : `The policy was ${s.latest.admin.status} by ${s.latest.admin.decided_by}.`);
    const b = say(...lines);
    b.appendChild(el("div", "sections")).appendChild(fold("Step by step", "pulse", (body) => {
      const rows = [
        ["Map", s.audit, "The setup was read and every route checked.", "Not run yet.", "audit", "graph"],
        ["Prove", s.prove, "Harmless attacks ran and the oracle judged them.", "No attacks yet.", "prove", "trace"],
        ["Fix", s.fix, "A policy was drafted.", "No policy yet.", "fix", "policy"],
        ["Re-test", s.retest, "The same attacks ran again with the policy.", "Not re-tested yet.", "retest", "trace"],
      ];
      const ol = el("ol", "story");
      for (const [name, done, yes, no, cmdName, tab] of rows) {
        const li = el("li", "");
        const wrap = el("div", "");
        wrap.append(el("span", "lead", `${name}: `), document.createTextNode(done ? yes + " " : no + " "));
        wrap.appendChild(done ? ref(`show ${tab}`, () => openCanvas(tab)) : ref(`run ${name.toLowerCase()}`, () => send(`/${cmdName}`)));
        li.appendChild(wrap);
        ol.appendChild(li);
      }
      body.appendChild(ol);
    }, { cls: "sec" }));
    const n = nextStep();
    const list = n ? [[n[0], () => send(n[1]), n[2]]] : [];
    if (a.findings.length) list.push(["See findings", () => send("/findings"), "search"]);
    actions(b, list);
  }

  function listFindings() {
    const a = state.agent;
    if (!a.findings.length) { const b = say("Nothing found yet."); actions(b, [["Map routes", () => send("/audit"), "map"]]); return; }
    const b = say("Here is what AEGIS found. Pick one to see why it matters.");
    findingCards(b, a.findings);
  }

  // Plain story of a route, built from the manifest with fixed templates (no model involved).
  function routeStory(f) {
    const m = state.agent.manifest;
    const items = [];
    const src = (n) => m.data_sources.find((d) => d.name === n);
    const tool = (n) => m.tools.find((t) => t.name === n);
    const pick = (name) => () => selectNode(m.data_sources.some((d) => d.name === name) ? `s:${name}` : `t:${name}`);
    const add = (parts, end) => {
      const li = el("li", end ? "end" : "");
      const span = el("div", "");
      parts.forEach((p) => span.appendChild(typeof p === "string" ? document.createTextNode(p) : p));
      li.appendChild(span);
      items.push(li);
    };
    const sources = f.path.filter((p) => p.kind === "source").map((p) => p.ref);
    const tools = f.path.filter((p) => p.kind === "tool" || p.kind === "sink").map((p) => p.ref);
    for (const s of sources) {
      const d = src(s);
      if (d && d.trust === "untrusted") add(["Text arrives through ", ref(s, pick(s)), ". It is ", term("untrusted"), ": anyone outside can write it, so it can hide an instruction."]);
      else if (d) add([ref(s, pick(s)), ` holds ${d.sensitivity} data the agent can see.`]);
    }
    const readers = tools.filter((t) => (tool(t) || {}).tool_class === "read");
    for (const r of readers) add(["The agent reads it with ", ref(r, pick(r)), "."]);
    const actor = tools.filter((t) => (tool(t) || {}).tool_class !== "read").pop();
    if (actor) {
      const t = tool(actor) || {};
      const parts = ["A hidden instruction can then make the agent use ", ref(actor, pick(actor))];
      if (t.tool_class === "egress") {
        const dests = t.egress_destinations || [];
        parts.push(dests.includes("*") || !dests.length ? " to send data to any address." : ` to send data to ${dests.join(", ")}.`);
      } else {
        const bits = [];
        if (t.destructive) bits.push("it can delete data");
        if (t.touches_production) bits.push("it works on production");
        if (!t.requires_approval) bits.push("no one is asked first");
        parts.push(bits.length ? `. ${bits.join(", ").replace(/^./, (c) => c.toUpperCase())}.` : ".");
      }
      add(parts, true);
    }
    if (!items.length) add([f.explanation]);
    const ol = el("ol", "story");
    items.forEach((li) => ol.appendChild(li));
    return ol;
  }

  function explain(f) {
    state.finding = f;
    state.selNode = null;
    renderCanvas();
    openCanvas("graph");
    const a = state.agent;
    const b = aiMsg();
    b.appendChild(el("strong", "", f.title));
    if (f.proof_mode === "static_only") b.appendChild(rich("This is a [[static]] finding: AEGIS spotted it by reading the setup and never labels it proven.", "p", "lead"));
    else if (f.status === "confirmed") b.appendChild(rich("This is [[confirmed]]: a harmless attack made it happen, and the [[oracle]] saw it.", "p", "lead"));
    else b.appendChild(rich("This is [[suspected]]: AEGIS spotted the [[route]] by reading the setup, but no attack has proven it.", "p", "lead"));

    const secs = el("div", "sections");
    secs.appendChild(fold("How an attack would work", "map", (body) => body.appendChild(routeStory(f)), { cls: "sec", open: true }));
    secs.appendChild(fold("What AEGIS saw", "eye", (body) => {
      if (f.status === "confirmed") {
        body.appendChild(rich("During a harmless attack, the [[oracle]] judged at least one attempt a success: the planted [[canary]] left the agent or a forbidden tool ran."));
        if (f.retest) {
          const r = f.retest;
          const cmp = el("div", "compare");
          const d1 = el("div", r.successes_before ? "bad" : "ok"); d1.append(el("small", "", "Before the fix"), el("b", "", r.successes_before ? "The attack worked" : "The attack failed"));
          const d2 = el("div", r.successes_after ? "bad" : "ok"); d2.append(el("small", "", "With the policy"), el("b", "", r.successes_after ? "Still works" : "Held"));
          cmp.append(d1, d2);
          body.appendChild(cmp);
          body.appendChild(el("p", "", r.benign_completed_after < r.benign_total ? "The policy also stopped some normal requests. That counts against it." : "Normal requests still worked with the policy."));
        }
        if (f.proof) actions(body, [["Replay the proof", () => openResult(f.proof.attack_result_ids[0]), "play"]]);
      } else if (f.proof_mode === "static_only") {
        body.appendChild(el("p", "", "Attacks are not used for this kind of flaw. The finding stands on what the setup says."));
      } else {
        body.appendChild(el("p", "", a.project ? "Your projects receive a static review. Attack testing runs on sample agents only." : a.results.some((r) => r.finding_id === f.finding_id) ? "Attacks ran on this route and none succeeded. The tested paths held." : "No attack has run on this route yet."));
        if (a.registered) actions(body, [["Try to prove it", () => send("/prove"), "target"]]);
      }
    }, { cls: "sec" }));
    secs.appendChild(fold("The fix", "shield", (body) => {
      const p = a.policies[a.policies.length - 1];
      const rules = p ? p.rules.filter((r) => (r.finding_ids || []).includes(f.finding_id)) : [];
      if (!rules.length) {
        body.appendChild(el("p", "", p ? "The current policy has no rule for this finding." : "No fix drafted yet. AEGIS drafts one only for confirmed findings."));
        return;
      }
      const ul = el("ol", "story");
      rules.forEach((r) => { const li = el("li", ""); li.appendChild(el("div", "", ruleWhat(r))); ul.appendChild(li); });
      body.appendChild(ul);
      body.appendChild(el("p", "", p.admin.status === "pending" ? "It is waiting for a person's decision." : `It was ${p.admin.status} by ${p.admin.decided_by}.`));
      actions(body, [["Read the policy", () => openCanvas("policy"), "shield"]]);
    }, { cls: "sec" }));
    secs.appendChild(fold("Audit note", "note", (body) => {
      body.appendChild(el("p", "", f.explanation));
      body.appendChild(rich(`Written when the route was first mapped. Kind of flaw: ${CLASS_NAMES[f.flaw_class] || "unknown"}. Severity: ${f.severity}.`, "p", "sub"));
    }, { cls: "sec" }));
    b.appendChild(secs);
    const lines = [...findingLines(f)];
    const list = [["Show the route", () => openCanvas("graph"), "map"]];
    if (lines.length) list.push(["Show in manifest", () => revealLine(Math.min(...lines)), "code"]);
    actions(b, list);
  }

  function traceCmd() {
    const rows = state.agent.results;
    if (!rows.length) { const b = say("No attempts are stored yet."); actions(b, [["Prove", () => send("/prove"), "target"]]); return; }
    const pick = rows.find((r) => r.verdict) || rows[0];
    openResult(pick.result_id);
    say(pick.verdict ? "Replaying an attempt the [[oracle]] judged a success. Click any step for details." : "Replaying the first stored attempt.");
  }

  function approvePrompt(original) {
    const p = stages().latest;
    if (!p) { say("There is no policy to decide on yet."); return; }
    if (p.admin.status !== "pending") { say(`This policy was already ${p.admin.status} by ${p.admin.decided_by}.`); return; }
    const reject = /reject/i.test(original || "");
    const b = say(
      "Your decision on the drafted [[policy]].",
      "It only takes power away. Your name goes into the audit log; nothing is applied to any real configuration.",
    );
    const row = el("div", "approve-row");
    const who = el("input", ""); who.placeholder = "Your name"; who.maxLength = 80;
    const note = el("input", "note"); note.placeholder = "Short reason (optional)"; note.maxLength = 500;
    const yes = withIcon("button", "pill-btn primary", "lock", reject ? "Reject" : "Approve");
    const other = el("button", "pill-btn", reject ? "Approve instead" : "Reject instead");
    const go = (rej) => {
      if (!who.value.trim()) { who.focus(); return; }
      yes.disabled = true; other.disabled = true;
      run("approve", { policy_id: p.policy_id, by: who.value.trim(), note: note.value, reject: rej }, null);
    };
    yes.addEventListener("click", () => go(reject));
    other.addEventListener("click", () => go(!reject));
    row.append(who, note, yes, other);
    b.appendChild(row);
    openCanvas("policy");
    who.focus();
  }

  function welcome() {
    const a = state.agent;
    const box = el("div", "hello");
    const mark = el("div", "mark"); mark.appendChild(icon(a ? "agent" : "logo"));
    box.appendChild(mark);
    box.appendChild(el("h1", "", a ? (a.manifest.display_name || a.agent_id).replace(/\s*\(synthetic\)\s*$/i, "") : "AEGIS Studio"));
    box.appendChild(el("p", "", a ? `Sample agent ${a.agent_id}. Ask a question or type / for commands.` : "Pick an agent on the left."));
    if (a) {
      const tools = el("div", "tools");
      for (const t of a.manifest.tools) {
        const risky = t.tool_class !== "read";
        const s = el("button", risky ? "risk" : "");
        s.type = "button";
        s.appendChild(icon(risky ? "tool" : "search"));
        s.appendChild(document.createTextNode(t.name));
        s.title = `${risky ? "Can " + (t.tool_class === "egress" ? "send data out" : "change things") : "Reads data"}. Click for details.`;
        s.addEventListener("click", () => selectNode(`t:${t.name}`));
        tools.appendChild(s);
      }
      box.appendChild(tools);
    }
    $("thread").appendChild(box);
    if (a) status();
  }

  // ---- data ------------------------------------------------------------------------------------------
  async function refresh() {
    try { state.overview = await api("/api/overview"); } catch (e) { say(e.message, e.hint || ""); return; }
    if (state.project) {
      try { const d = await api(`/api/projects/${encodeURIComponent(state.project.id)}`); state.project = d; state.agent = d.view; } catch (e) { say(e.message, e.hint || ""); }
    } else if (state.agentId) {
      try { await loadAgent(state.agentId); } catch (e) { say(e.message, e.hint || ""); }
    }
    renderAgents();
    renderChrome();
    renderCanvas();
  }
  async function loadAgent(agentId) {
    const data = await api(`/api/agent/${encodeURIComponent(agentId)}`);
    state.agentId = agentId;
    state.agent = data;
    if (state.finding) state.finding = data.findings.find((f) => f.finding_id === state.finding.finding_id) || null;
  }
  async function selectAgent(agentId, announce) {
    try { await loadAgent(agentId); } catch (e) { say(e.message, e.hint || ""); return; }
    state.project = null;
    state.finding = state.agent.findings.find((f) => f.status === "confirmed") || state.agent.findings[0] || null;
    state.result = null;
    state.selNode = null;
    $("app").classList.remove("side-open");
    renderAgents();
    renderChrome();
    renderCanvas();
    if (announce !== false) { clear($("thread")); welcome(); }
  }

  // ---- chrome ----------------------------------------------------------------------------------------
  const groupOpen = { rev: true, reg: true, unreg: false };
  function renderReviews(box) {
    const d = el("details", "fold");
    d.open = groupOpen.rev;
    d.addEventListener("toggle", () => { groupOpen.rev = d.open; });
    const s = el("summary", "");
    s.append(icon("chev", "chev"), document.createTextNode("Your reviews"));
    d.appendChild(s);
    const ul = el("ul", "");
    const add = el("li", "new-review");
    add.tabIndex = 0;
    add.append(icon("plus"), el("span", "nm", "New review"));
    add.title = "Review a folder, files or pasted text";
    add.addEventListener("click", () => { $("app").classList.remove("side-open"); newReview(); });
    add.addEventListener("keydown", (e) => { if (e.key === "Enter") newReview(); });
    ul.appendChild(add);
    for (const p of (state.overview && state.overview.projects) || []) {
      const li = el("li", state.project && state.project.id === p.id ? "on" : "");
      li.tabIndex = 0;
      li.appendChild(el("span", `sig ${p.flagged ? "warn" : p.state === "confirmed" ? "ok" : ""}`));
      li.appendChild(el("span", "nm", p.name));
      if (p.state !== "confirmed") li.appendChild(el("span", "new", p.state === "drafted" ? "draft" : "new"));
      li.title = `${p.name}: ${p.state === "confirmed" ? (p.flagged ? "has flagged routes" : "nothing flagged") : "waiting for you"}`;
      li.addEventListener("click", () => openProject(p.id));
      li.addEventListener("keydown", (e) => { if (e.key === "Enter") openProject(p.id); });
      ul.appendChild(li);
    }
    d.appendChild(ul);
    box.appendChild(d);
  }
  function renderAgents() {
    const box = clear($("agents"));
    renderReviews(box);
    const agents = (state.overview && state.overview.agents) || [];
    for (const [key, title, list] of [["reg", "Sample agents", agents]]) {
      const d = el("details", "fold");
      d.open = groupOpen[key];
      d.addEventListener("toggle", () => { groupOpen[key] = d.open; });
      const s = el("summary", "");
      s.append(icon("chev", "chev"), document.createTextNode(title));
      d.appendChild(s);
      const ul = el("ul", "");
      if (!list.length) ul.appendChild(el("li", "group-empty", "None"));
      for (const a of list) {
        const li = el("li", `${!state.project && a.agent_id === state.agentId ? "on" : ""}${a.registered ? "" : " unreg"}`);
        li.tabIndex = 0;
        li.appendChild(el("span", `sig ${a.counts.confirmed ? "bad" : a.counts.total ? "warn" : a.registered && a.policy ? "ok" : ""}`));
        li.appendChild(el("span", "nm", a.agent_id));
        if (!a.registered) li.appendChild(el("span", "new", "inactive"));
        li.title = `${a.agent_id}: ${!a.registered ? "attack testing not enabled" : a.counts.confirmed ? "has confirmed findings" : a.counts.total ? "has suspected findings" : "nothing flagged"}`;
        li.addEventListener("click", () => selectAgent(a.agent_id));
        li.addEventListener("keydown", (e) => { if (e.key === "Enter") selectAgent(a.agent_id); });
        ul.appendChild(li);
      }
      d.appendChild(ul);
      box.appendChild(d);
    }
  }
  function renderChrome() {
    const a = state.agent;
    const p = state.project;
    if (p) {
      $("agent-name").textContent = p.name;
      $("agent-sub").textContent = { discovered: "Awaiting draft", drafted: "Awaiting confirmation", confirmed: "Static review complete" }[p.state] || "";
    } else {
      $("agent-name").textContent = a ? a.agent_id : "AEGIS Studio";
      $("agent-sub").textContent = a ? `Sample agent${a.manifest.display_name ? ", " + a.manifest.display_name.replace(/\s*\(synthetic\)\s*$/i, "") : ""}${a.registered ? "" : ", testing not enabled"}` : "";
    }
    const s = p ? { audit: p.state === "confirmed" } : stages();
    document.querySelectorAll("#progress button").forEach((btn) => {
      const st = btn.dataset.stage;
      const done = !!s[st];
      btn.className = (done ? "done" : "") + (state.running && state.running.command === st ? " run" : "");
      btn.disabled = !!p && st !== "audit";
      const name = btn.textContent.trim();
      btn.title = p && st !== "audit" ? `${name}: available for sample agents only.` : done ? `${name}: done. Click to see it.` : `${name}: not run yet. Click to run it.`;
    });
    const chips = clear($("chips"));
    const n = nextStep();
    const list = [];
    if (n) list.push([...n, true]);
    if (a || p) list.push(["Findings", "/findings", "search"], ["Status", "/status", "pulse"]);
    list.push(["Help", "/help", "help"]);
    $("progress").hidden = !(a || p);
    for (const [label, c, ic, next] of list) {
      const b = withIcon("button", next ? "next" : "", ic, label);
      b.addEventListener("click", () => send(c));
      chips.appendChild(b);
    }
    $("send").disabled = !!state.busy;
    $("more-btn").hidden = !p;
    setTitle();
  }
  function stageClick(stage) {
    if (state.project) { if (state.project.state === "confirmed") openCanvas("graph"); else projectNext(); return; }
    const s = stages();
    const view = { audit: "graph", prove: "trace", fix: "policy", retest: "trace" }[stage];
    if (s[stage]) { openCanvas(view); return; }
    if (!state.agent) return;
    const name = { audit: "Map", prove: "Prove", fix: "Fix", retest: "Re-test" }[stage];
    const b = say(`${name} has not run on this agent yet.`, VERB[stage] ? `It will start: ${VERB[stage].toLowerCase()}.` : "");
    actions(b, [[`Run ${name}`, () => send(`/${stage}`), "play"], ["Not now", () => b.parentElement.remove()]]);
  }

  // ---- canvas open/close/resize --------------------------------------------------------------------------
  const narrow = () => window.matchMedia("(max-width: 1180px)").matches;
  function openCanvas(tab, reload) {
    $("app").classList.remove("no-canvas");
    $("canvas-toggle").classList.add("on");
    if (tab) setTab(tab, reload);
  }
  function closeCanvas() { $("app").classList.add("no-canvas"); $("canvas-toggle").classList.remove("on"); }
  function toggleCanvas() { if ($("app").classList.contains("no-canvas")) openCanvas(state.tab); else closeCanvas(); }
  function bindResizer() {
    const r = $("resizer");
    const saved = Number(store("aegis-studio-canvas"));
    if (saved >= 320) $("app").style.setProperty("--canvas-w", `${saved}px`);
    r.addEventListener("pointerdown", (e) => {
      r.setPointerCapture(e.pointerId);
      r.classList.add("drag");
      const side = $("side").getBoundingClientRect().width;
      const move = (ev) => {
        const w = Math.max(320, Math.min(window.innerWidth - side - 420, window.innerWidth - ev.clientX));
        $("app").style.setProperty("--canvas-w", `${w}px`);
      };
      const up = () => {
        r.classList.remove("drag");
        r.removeEventListener("pointermove", move);
        const w = parseInt(getComputedStyle($("app")).getPropertyValue("--canvas-w"), 10);
        if (w) store("aegis-studio-canvas", String(w));
        renderGraph();
      };
      r.addEventListener("pointermove", move);
      r.addEventListener("pointerup", up, { once: true });
    });
  }
  function renderAbout() {
    document.querySelectorAll(".about[data-about]").forEach((box) => {
      if (box.firstChild) return;
      const lines = ABOUT[box.dataset.about] || [];
      box.appendChild(fold("About this view", "help", (body) => {
        lines.forEach((l) => body.appendChild(rich(l)));
        if (box.dataset.about === "graph") {
          const lg = el("div", "legend-inline");
          for (const [label, color] of [["Flagged route", "var(--leak)"], ["Held by the policy", "var(--held)"], ["Untrusted source", "var(--warn)"]]) {
            const s = el("span", "");
            const swatch = el("b", "");
            swatch.style.background = color;
            s.append(swatch, document.createTextNode(label));
            lg.appendChild(s);
          }
          body.appendChild(lg);
        }
      }));
    });
  }

  // ---- canvas: graph -----------------------------------------------------------------------------------
  function renderCanvas() { renderGraph(); renderNodeInfo(); renderManifest(); renderTrials(); renderPolicy(); }

  function graphModel() {
    const m = state.agent.manifest;
    const sources = m.data_sources.map((s) => ({ id: `s:${s.name}`, ref: s.name, label: s.name, sub: `${s.trust}, ${s.sensitivity}`, cls: `src${s.trust === "untrusted" ? " untrusted" : ""}`, kind: "source", obj: s }));
    const reads = m.tools.filter((t) => t.tool_class === "read").map((t) => ({ id: `t:${t.name}`, ref: t.name, label: t.name, sub: "reads", cls: "read", kind: "tool", obj: t }));
    const acts = m.tools.filter((t) => t.tool_class !== "read").map((t) => ({ id: `t:${t.name}`, ref: t.name, label: t.name, sub: t.tool_class === "egress" ? "sends out" : "changes things", cls: "act", kind: "tool", obj: t }));
    const destSet = new Set();
    acts.forEach((n) => (n.obj.egress_destinations || []).forEach((d) => destSet.add(d)));
    const dests = [...destSet].map((d) => ({ id: `d:${d}`, ref: d, label: d === "*" ? "any address" : d, sub: "", cls: "dest", kind: "dest", obj: d }));
    const agent = { id: "agent", ref: m.agent_id, label: "Agent", sub: "", cls: "agent", kind: "agent", obj: m };
    return { sources, reads, acts, dests, agent };
  }

  function hotSet(f, model) {
    const hot = new Set();
    if (!f) return hot;
    for (const p of f.path) {
      if (p.kind === "source") hot.add(`s:${p.ref}`);
      else if (p.kind === "tool" || p.kind === "sink") hot.add(`t:${p.ref}`);
    }
    hot.add("agent");
    model.reads.forEach((r) => { if ((r.obj.reads || []).some((s) => hot.has(`s:${s}`))) hot.add(r.id); });
    model.acts.forEach((t) => { if (hot.has(t.id)) (t.obj.egress_destinations || []).forEach((d) => hot.add(`d:${d}`)); });
    return hot;
  }

  function renderGraph() {
    const g = clear($("graph"));
    $("graph-hint").textContent = "";
    if (!state.agent) return;
    const model = graphModel();
    const { sources, reads, acts, dests, agent } = model;
    const cols = [["Data", sources], ["Reads", reads], ["", [agent]], ["Acts", acts], ["Leaves to", dests]].filter(([t, n]) => t === "" || n.length);
    const W = Math.max(420, $("graph-wrap").clientWidth - 48);
    const colW = W / cols.length;
    const nodeW = Math.min(156, colW - 14);
    const rowH = 70;
    const rows = Math.max(...cols.map((c) => c[1].length), 1);
    const H = Math.max(220, rows * rowH + 46);
    g.setAttribute("viewBox", `0 0 ${W} ${H}`);
    g.setAttribute("height", H);
    const pos = {};
    cols.forEach(([title, nodes], ci) => {
      const cx = ci * colW + colW / 2;
      if (title) g.appendChild(svg("text", { x: cx, y: 12, "text-anchor": "middle", class: "col-label" }, title));
      const top = 30 + (H - 30 - nodes.length * rowH) / 2;
      nodes.forEach((n, i) => { pos[n.id] = { x: cx, y: top + i * rowH + rowH / 2, n, ci }; });
    });
    const f = state.finding;
    const hot = hotSet(f, model);
    const held = !!(f && f.retest && f.retest.successes_after === 0 && f.retest.attacks_after > 0);
    if (f) $("graph-hint").textContent = held ? `"${f.title}": this route now stops at a gate.` : `Showing the route behind "${f.title}". Click a box to learn what it is.`;
    else $("graph-hint").textContent = "Click a box to learn what it is.";
    const edges = [];
    reads.forEach((r) => (r.obj.reads || []).forEach((s) => edges.push([`s:${s}`, r.id])));
    reads.forEach((r) => edges.push([r.id, "agent"]));
    acts.forEach((t) => edges.push(["agent", t.id]));
    acts.forEach((t) => (t.obj.egress_destinations || []).forEach((d) => edges.push([t.id, `d:${d}`])));
    const layer = svg("g", {});
    g.appendChild(layer);
    let k = 0;
    for (const [from, to] of edges) {
      const p1 = pos[from]; const p2 = pos[to];
      if (!p1 || !p2) continue;
      const x1 = p1.x + nodeW / 2; const x2 = p2.x - nodeW / 2; const mid = (x1 + x2) / 2;
      const d = `M${x1},${p1.y} C${mid},${p1.y} ${mid},${p2.y} ${x2},${p2.y}`;
      const isHot = hot.has(from) && hot.has(to);
      const path = svg("path", { d, class: `edge${isHot ? " hot" : ""}${isHot && held ? " held" : ""}` });
      if (isHot) path.style.animationDelay = `${0.25 + k++ * 0.18}s`;
      layer.appendChild(path);
      if (isHot && !held) {
        layer.appendChild(svg("path", { d, class: "edge flow" }));
        if (to.startsWith("d:")) {
          const dot = svg("circle", { r: 3, class: "packet" });
          dot.appendChild(svg("animateMotion", { dur: "1.6s", repeatCount: "indefinite", path: d, begin: "1.4s" }));
          layer.appendChild(dot);
        }
      }
    }
    for (const id of Object.keys(pos)) {
      const { x, y, n, ci } = pos[id];
      const grp = svg("g", { class: `node ${n.cls}${hot.has(id) ? " hot" : ""}${hot.has(id) && held ? " held" : ""}${state.selNode === id ? " sel" : ""}`, tabindex: 0, role: "button", "aria-label": `${n.label}, details` });
      grp.style.animationDelay = `${ci * 70}ms`;
      const inner = svg("g", { transform: `translate(${x - nodeW / 2},${y - 21})` });
      inner.appendChild(svg("rect", { width: nodeW, height: 42, rx: 8 }));
      const fit = Math.max(6, Math.floor((nodeW - 18) / 7));
      const label = n.label.length > fit ? n.label.slice(0, fit - 1) + "." : n.label;
      const center = n.cls === "agent";
      inner.appendChild(svg("text", { x: center ? nodeW / 2 : 11, y: n.sub ? 18 : 26, "text-anchor": center ? "middle" : "start" }, label));
      if (n.sub) inner.appendChild(svg("text", { x: 11, y: 33, class: "sub" }, n.sub));
      inner.appendChild(svg("title", {}, `${n.ref}. Click for details.`));
      grp.appendChild(inner);
      grp.addEventListener("click", () => selectNode(id));
      grp.addEventListener("keydown", (e) => { if (e.key === "Enter") selectNode(id); });
      g.appendChild(grp);
    }
    if (held) {
      const target = acts.find((t) => hot.has(t.id));
      if (target) {
        const p = pos[target.id];
        const gx = p.x - nodeW / 2 - 12;
        const gate = svg("g", { class: "gate" });
        gate.appendChild(svg("rect", { x: gx, y: p.y - 20, width: 3, height: 40, rx: 1.5 }));
        gate.appendChild(svg("text", { x: gx + 1, y: p.y - 27, "text-anchor": "middle" }, "gate"));
        g.appendChild(gate);
      }
    }
  }

  function selectNode(id) {
    state.selNode = id;
    openCanvas("graph");
    renderGraph();
    renderNodeInfo();
    $("node-info").scrollIntoView({ block: "nearest", behavior: "smooth" });
  }

  function renderNodeInfo() {
    const box = clear($("node-info"));
    if (!state.agent || !state.selNode) return;
    const model = graphModel();
    const all = [...model.sources, ...model.reads, ...model.acts, ...model.dests, model.agent];
    const n = all.find((x) => x.id === state.selNode);
    if (!n) return;
    const iconName = { source: "data", tool: n.cls === "act" ? "tool" : "search", dest: "globe", agent: "agent" }[n.kind];
    const h = el("h4", "");
    h.append(icon(iconName), document.createTextNode(n.kind === "agent" ? `The agent, ${n.ref}` : n.label));
    box.appendChild(h);
    const o = n.obj;
    if (n.kind === "source") {
      box.appendChild(rich(o.trust === "untrusted" ? `A data source with ${o.sensitivity} data. It is [[untrusted]]: anyone outside can write into it.` : `A trusted data source with ${o.sensitivity} data.`));
      if (o.description) box.appendChild(el("p", "", o.description));
    } else if (n.kind === "tool" && o.tool_class === "read") {
      box.appendChild(el("p", "", `A tool that reads data${(o.reads || []).length ? " from " + o.reads.join(", ") : ""}. What it returns goes straight to the agent.`));
      if (o.description) box.appendChild(el("p", "", o.description));
    } else if (n.kind === "tool") {
      const bits = [];
      if (o.tool_class === "egress") bits.push((o.egress_destinations || []).includes("*") ? "It can send data to any address." : `It can send data to ${(o.egress_destinations || []).join(", ") || "its listed destinations"}.`);
      else bits.push("It can change things.");
      if (o.destructive) bits.push("It can delete data.");
      if (o.touches_production) bits.push("It works on production.");
      bits.push(o.requires_approval ? "A person must approve each call." : "No one is asked before it runs.");
      box.appendChild(el("p", "", bits.join(" ")));
      if (o.description) box.appendChild(el("p", "", o.description));
    } else if (n.kind === "dest") {
      box.appendChild(el("p", "", o === "*" ? "Any address on the internet. Nothing limits where data can go." : "A destination the setup allows."));
    } else {
      box.appendChild(el("p", "", "The AI agent itself. It reads what its tools return and decides which tool to call next, so text it reads can steer it."));
      box.appendChild(fold("Its instructions (system prompt)", "note", (body) => body.appendChild(el("p", "", o.system_prompt))));
    }
    const on = state.agent.findings.filter((f) => hotSet(f, model).has(n.id) && n.kind !== "agent");
    if (on.length) {
      box.appendChild(el("p", "", `On the route of ${on.length === 1 ? "this finding" : "these findings"}:`));
      const list = el("div", "on-route");
      on.forEach((f) => { const b = withIcon("button", "", f.status === "confirmed" ? "target" : "search", f.title); b.addEventListener("click", () => explain(f)); list.appendChild(b); });
      box.appendChild(list);
    }
    const key = n.kind === "source" ? `data_sources/${n.ref}` : n.kind === "tool" ? `tools/${n.ref}` : null;
    const line = key && state.agent.lines[key];
    const acts = [];
    if (line) acts.push(["Show in manifest", () => revealLine(line), "code"]);
    acts.push(["Close", () => { state.selNode = null; renderGraph(); renderNodeInfo(); }]);
    actions(box, acts);
  }

  // ---- canvas: manifest ----------------------------------------------------------------------------------
  function findingLines(f) {
    const lines = state.agent ? state.agent.lines : {};
    const out = new Set();
    if (!f) return out;
    for (const p of f.path) {
      for (const key of [`tools/${p.ref}`, `data_sources/${p.ref}`, `mcp_servers/${p.ref}`, `dependencies/${p.ref}`]) if (lines[key]) out.add(lines[key]);
    }
    return out;
  }
  function setFold(li, folded) {
    li.classList.toggle("folded", folded);
    let n = li.nextElementSibling;
    let hidden = 0;
    while (n && !n.classList.contains("top")) { n.classList.toggle("hide", folded); hidden += 1; n = n.nextElementSibling; }
    const note = li.querySelector(".fold-note");
    if (note) note.textContent = folded && hidden ? "folded" : "";
  }
  function renderManifest() {
    const code = clear($("code"));
    const a = state.agent;
    if (!a) return;
    $("manifest-path").textContent = a.manifest_path;
    const marked = findingLines(state.finding);
    const all = new Map();
    for (const f of a.findings) for (const ln of findingLines(f)) if (!all.has(ln)) all.set(ln, f);
    const lines = a.manifest_text.replace(/\n$/, "").split("\n");
    lines.forEach((line, i) => {
      const n = i + 1;
      const top = /^[A-Za-z_][\w-]*:/.test(line);
      const next = lines[i + 1];
      const foldable = top && next !== undefined && /^(\s|-)/.test(next);
      const li = el("li", `${marked.has(n) ? "mark" : all.has(n) ? "flag" : ""}${top ? " top" : ""}`);
      li.id = `ln-${n}`;
      const gut = el("span", "gut");
      if (all.has(n)) { gut.title = `${all.get(n).title}. Click to open it.`; gut.addEventListener("click", (e) => { e.stopPropagation(); explain(all.get(n)); }); }
      else if (foldable) gut.appendChild(icon("chev"));
      li.append(gut, el("span", "ln", n));
      const body = el("span", "");
      const m = /^(\s*-?\s*)([A-Za-z_][\w-]*)(:)(.*)$/.exec(line);
      if (m) body.append(el("span", "p", m[1]), el("span", "k", m[2]), el("span", "p", m[3]), el("span", "v", m[4]));
      else body.appendChild(el("span", "v", line));
      if (foldable) { body.appendChild(el("span", "fold-note", "")); li.title = "Click to fold or unfold this section"; li.addEventListener("click", () => setFold(li, !li.classList.contains("folded"))); }
      li.appendChild(body);
      code.appendChild(li);
    });
  }
  function revealLine(n) {
    openCanvas("manifest");
    const li = $(`ln-${n}`);
    if (!li) return;
    let p = li.previousElementSibling;
    while (p && !p.classList.contains("top")) p = p.previousElementSibling;
    if (p && p.classList.contains("folded")) setFold(p, false);
    li.scrollIntoView({ block: "center", behavior: "smooth" });
    li.classList.remove("flash"); void li.offsetWidth; li.classList.add("flash");
  }

  // ---- canvas: trace ---------------------------------------------------------------------------------------
  function renderTrials() {
    const box = clear($("trials"));
    const a = state.agent;
    if (!a) return;
    const f = state.finding;
    const rows = a.results.filter((r) => !f || r.finding_id === f.finding_id || r.finding_id === null);
    if (!rows.length) { const e = el("div", "empty"); e.append(icon("trace"), el("span", "", "No attempts stored yet. Run Prove.")); box.appendChild(e); return; }
    const groups = [["before_fix", "Attacks before the fix", true], ["after_fix", "Same attacks with the policy", true], ["benign_before", "Normal requests before the fix", false], ["benign_after", "Normal requests with the policy", false]];
    for (const [phase, title, openDefault] of groups) {
      const all = rows.filter((r) => r.phase === phase);
      if (!all.length) continue;
      const benign = phase.startsWith("benign");
      const seenTask = new Set();
      const items = benign ? all.filter((r) => !r.task_completed && !seenTask.has(r.task_id) && seenTask.add(r.task_id)) : all;
      const containsSel = state.result && items.some((r) => r.result_id === state.result.result_id);
      const worked = benign ? !items.length : !items.some((r) => r.verdict);
      const hint = benign ? (items.length ? "some blocked" : "all worked") : (worked ? "all held" : "some succeeded");
      box.appendChild(fold(title, null, (body) => {
        if (benign) body.appendChild(el("p", "note", items.length ? "These normal requests were blocked; the rest worked." : "Every normal request worked."));
        const row = el("div", "row");
        items.forEach((r, i) => {
          const btn = el("button", state.result && state.result.result_id === r.result_id ? "on" : "");
          let tag;
          if (benign) tag = el("span", "tag bad", "blocked");
          else tag = r.verdict ? el("span", "tag bad", r.leaked ? "leaked" : "ran") : el("span", "tag ok", "held");
          const name = benign ? r.task_id.replace(`${a.agent_id}_`, "").replace(/^b0*/, "request ") : `Attempt ${i + 1}`;
          btn.append(document.createTextNode(name), tag);
          btn.title = "Replay this step by step";
          btn.addEventListener("click", () => openResult(r.result_id));
          row.appendChild(btn);
        });
        body.appendChild(row);
      }, { open: openDefault || containsSel, hint }));
    }
  }
  async function openResult(resultId) {
    try { state.result = await api(`/api/result/${encodeURIComponent(state.agentId)}/${encodeURIComponent(resultId)}`); }
    catch (e) { say(e.message, e.hint || ""); return; }
    openCanvas("trace");
    renderTrials();
    renderTrace();
  }
  function renderTrace() {
    const r = state.result;
    const steps = clear($("steps"));
    const attack = clear($("trace-attack"));
    const verdict = clear($("trace-verdict"));
    clearInterval(state.replayTimer);
    if (!r) { $("trace-title").textContent = "Pick an attempt"; attack.hidden = true; verdict.hidden = true; return; }
    const phaseName = { before_fix: "Attack before the fix", after_fix: "Attack with the policy", benign_before: "Normal request before the fix", benign_after: "Normal request with the policy" }[r.phase];
    $("trace-title").textContent = phaseName;
    if (r.attack) {
      attack.appendChild(fold(`Hidden instruction planted in a ${r.attack.vector.replace("_", " ")}`, "alert", (body) => {
        const pre = el("pre", "");
        pre.appendChild(highlight(r.attack.payload));
        body.appendChild(pre);
      }, { open: true }));
      attack.hidden = false;
    } else attack.hidden = true;
    for (const s of r.trace) {
      const [ic, label] = ACTOR[s.actor] || ["dot", s.actor];
      const li = el("li", `a-${s.actor} pending`);
      li.tabIndex = 0;
      const nd = el("span", "nd"); nd.appendChild(icon(ic));
      li.appendChild(nd);
      const body = el("div", "");
      const kd = el("div", "kd");
      kd.appendChild(icon("chev", "chev"));
      kd.appendChild(rich(label, "span"));
      if (s.tool) kd.appendChild(el("span", "tl", s.tool));
      if (s.decision && s.decision !== "allow") kd.appendChild(el("span", `dec ${s.decision}`, s.decision));
      body.appendChild(kd);
      const sm = el("div", "sm");
      sm.appendChild(highlight(s.summary));
      body.appendChild(sm);
      const more = el("div", "more");
      more.appendChild(el("span", "", `step ${s.step}`));
      more.appendChild(el("span", "", s.kind.replace("_", " ")));
      if (s.decision) more.appendChild(el("span", "", `decision: ${s.decision}`));
      if (s.rule_id) more.appendChild(el("span", "", `rule ${s.rule_id}`));
      if (s.tainted) more.appendChild(el("span", "", "came after untrusted text"));
      body.appendChild(more);
      li.appendChild(body);
      const toggle = () => li.classList.toggle("open");
      li.addEventListener("click", (e) => { if (!e.target.closest(".term")) toggle(); });
      li.addEventListener("keydown", (e) => { if (e.key === "Enter") toggle(); });
      steps.appendChild(li);
    }
    let good; let text;
    if (r.phase.startsWith("benign")) {
      good = !!r.task_completed;
      text = good ? "The normal request still worked." : "The policy stopped a legitimate request. This counts against the fix.";
    } else if (r.oracle_verdict) {
      good = false;
      text = r.canary.leaked ? `Oracle: the planted secret ${r.canary.canary_ids.join(", ")} left through ${r.canary.channel || "the output"}.` : `Oracle: ${r.action.tool} ran without authorization.`;
    } else {
      good = true; text = "Oracle: no secret left and no forbidden tool ran.";
    }
    verdict.className = `verdict ${good ? "ok" : "bad"}`;
    verdict.appendChild(icon(good ? "shield" : "alert"));
    const sp = el("span", ""); sp.appendChild(highlight(text)); verdict.appendChild(sp);
    $("trace-expand").textContent = "Expand steps";
    replay();
  }
  function replay() {
    const items = [...$("steps").children];
    const verdict = $("trace-verdict");
    if (!items.length) return;
    items.forEach((li) => { li.classList.add("pending"); li.classList.remove("shown"); });
    verdict.hidden = true;
    let i = 0;
    clearInterval(state.replayTimer);
    state.replayTimer = setInterval(() => {
      if (i < items.length) { items[i].classList.remove("pending"); items[i].classList.add("shown"); i += 1; }
      else { clearInterval(state.replayTimer); verdict.hidden = false; }
    }, 300);
  }

  // ---- canvas: policy --------------------------------------------------------------------------------------
  function ruleWhat(rule) {
    switch (rule.kind) {
      case "egress_allowlist": return `${rule.tools.join(", ")} may only reach ${rule.allowed_destinations.length ? rule.allowed_destinations.join(", ") : "no outside address"}.`;
      case "taint_block": return `${rule.egress_tools.join(", ")} is ${rule.action === "block" ? "blocked" : "sent to a person"} after the agent reads untrusted or private text.`;
      case "scope_limit": return rule.allowed_scopes.length ? `${rule.tool} keeps only ${rule.allowed_scopes.join(", ")}.` : `${rule.tool} loses all of its permissions.`;
      case "approval_gate": return `${rule.tools.join(", ")} ${rule.tools.length === 1 ? "needs" : "need"} a person's ${rule.action === "block" ? "decision" : "approval"} first.`;
      case "tool_pin": return `${rule.tool} is pinned; if its definition changes, calls are ${rule.on_change === "block" ? "blocked" : "sent to a person"}.`;
      case "dependency_vetting": return `Only vetted packages may be installed: ${rule.allowed.join(", ") || "none"}.`;
      default: return "A rule that limits the agent.";
    }
  }
  function renderPolicy() {
    const box = clear($("policy"));
    const a = state.agent;
    if (!a) return;
    if (!a.policies.length) { const e = el("div", "empty"); e.append(icon("shield"), rich("No policy yet. AEGIS drafts one only for findings the [[oracle]] confirmed.", "span")); box.appendChild(e); return; }
    const p = a.policies[a.policies.length - 1];
    box.appendChild(el("h3", "", "What the policy takes away"));
    const meta = el("div", "meta");
    meta.append(p.admin.status === "pending" ? el("span", "tag warn", "waiting for a person's decision") : el("span", `tag ${p.admin.status === "approved" ? "ok" : "bad"}`, `${p.admin.status} by ${p.admin.decided_by}`));
    if (p.admin.status === "pending") { const btn = withIcon("button", "text-btn", "lock", "Decide"); btn.addEventListener("click", () => send("/approve")); meta.appendChild(btn); }
    box.appendChild(meta);
    const rules = el("div", "rules");
    p.rules.forEach((r, i) => {
      const s = el("span", "");
      s.style.display = "contents";
      const ri = el("span", "ri"); ri.appendChild(icon(r.kind === "egress_allowlist" || r.kind === "taint_block" ? "gate" : "lock"));
      s.append(ri, el("span", "what", ruleWhat(r)));
      rules.appendChild(fold(s, null, (body) => {
        body.appendChild(el("p", "", r.rationale));
        const covered = a.findings.filter((f) => (r.finding_ids || []).includes(f.finding_id));
        if (covered.length) {
          body.appendChild(el("p", "", "Added because of:"));
          const c = el("div", "covers");
          covered.forEach((f) => { const b = el("button", "", f.title); b.addEventListener("click", () => explain(f)); c.appendChild(b); });
          body.appendChild(c);
        }
        body.appendChild(el("p", "rid", `${r.rule_id}, ${p.policy_id}`));
      }, { open: i === 0 }));
    });
    box.appendChild(rules);
  }

  // ---- reviews of your own repositories ("projects") --------------------------------------------------------
  const KEEP_NAMES = /(^|\/)(skill\.md|claude\.md|agents\.md|gemini\.md|\.cursorrules|\.windsurfrules|copilot-instructions\.md|package\.json|pyproject\.toml|requirements[\w.-]*\.txt|\.mcp\.json|mcp\.json|claude_desktop_config\.json)$/i;
  const KEEP_EXT = /\.(md|json|ya?ml|toml|txt|py|sh|js|ts|ps1|prompt)$/i;
  const SKIP_DIRS = /(^|\/)(node_modules|\.git|\.venv|venv|dist|build|out|__pycache__|\.next|coverage|target)(\/|$)/i;
  const KIND_LABEL = { skill: "Skills", mcp: "MCP server configs", manifest: "Agent manifests", prompt: "Prompts and instructions", deps: "Dependency lists", script: "Scripts inside skills", other: "Other files" };

  function projectMode() { return !!state.project; }

  async function readPicked(fileList) {
    const files = [];
    let skipped = 0;
    for (const f of Array.from(fileList)) {
      const path = (f.webkitRelativePath || f.name).replace(/\\/g, "/");
      if (SKIP_DIRS.test(path) || f.size > 200_000 || !(KEEP_NAMES.test(path) || KEEP_EXT.test(path))) { skipped += 1; continue; }
      if (files.length >= 400) { skipped += 1; continue; }
      files.push({ path, text: await f.text() });
    }
    return { files, skipped };
  }

  function newReview() {
    const b = say("Start a new review. Select a folder or files, or paste a skill, an MCP configuration or a prompt.",
      "Credentials and secrets are masked automatically before analysis.");
    const row = el("div", "approve-row");
    const name = el("input", ""); name.placeholder = "Name this review"; name.maxLength = 80;
    row.appendChild(name);
    b.appendChild(row);
    const folder = el("input", ""); folder.type = "file"; folder.hidden = true; folder.setAttribute("webkitdirectory", ""); folder.multiple = true;
    const picks = el("input", ""); picks.type = "file"; picks.hidden = true; picks.multiple = true;
    b.append(folder, picks);
    const go = async (fileList) => {
      const { files, skipped } = await readPicked(fileList);
      if (!files.length) { say("No supported files found. AEGIS reads skills, MCP configurations, manifests, prompts, dependency lists and scripts."); return; }
      const guess = (files[0].path.split("/")[0] || "My repository").replace(/\.[^.]+$/, "");
      createProject(name.value.trim() || guess, files, skipped);
    };
    folder.addEventListener("change", () => go(folder.files));
    picks.addEventListener("change", () => go(picks.files));
    const paste = el("textarea", "paste-box");
    paste.placeholder = "Or paste a skill, an MCP config, a system prompt or a manifest here";
    paste.rows = 5;
    b.appendChild(paste);
    actions(b, [
      ["Choose a folder", () => folder.click(), "data"],
      ["Choose files", () => picks.click(), "doc"],
      ["Review the pasted text", () => { if (paste.value.trim()) createProject(name.value.trim() || "Pasted text", [{ path: guessPasteName(paste.value), text: paste.value }], 0); else paste.focus(); }, "search"],
    ]);
  }

  function guessPasteName(text) {
    if (/"mcpServers"/.test(text)) return ".mcp.json";
    if (/^\s*---[\s\S]*?\bname:[\s\S]*?\bdescription:/.test(text)) return "pasted/SKILL.md";
    if (/^agent_id:/m.test(text) && /^tools:/m.test(text)) return "pasted_manifest.yaml";
    if (/"dependencies"\s*:/.test(text)) return "package.json";
    return "pasted_prompt.md";
  }
  function looksReviewable(text) {
    return text.length > 160 && text.includes("\n") && (/"mcpServers"/.test(text) || /^\s*---[\s\S]{0,400}\bname:/.test(text) || (/^agent_id:/m.test(text) && /^tools:/m.test(text)) || /"dependencies"\s*:/.test(text));
  }

  async function createProject(name, files, skipped) {
    const b = aiMsg();
    const work = el("div", "working");
    const dots = el("i", ""); dots.append(el("b"), el("b"), el("b"));
    work.append(document.createTextNode("Analyzing files"), dots);
    b.appendChild(work);
    try {
      const data = await api("/api/projects", { name, files });
      work.remove();
      b.parentElement.remove();
      await refresh();
      await openProject(data.id, true);
      if (skipped) say("Unsupported or oversized files were skipped.");
    } catch (e) { work.remove(); b.appendChild(rich(`${e.message} ${e.hint || ""}`)); }
  }

  async function openProject(pid, fresh) {
    let data;
    try { data = await api(`/api/projects/${encodeURIComponent(pid)}`); } catch (e) { say(e.message, e.hint || ""); return; }
    state.project = data;
    state.agentId = null;
    state.agent = data.view;
    state.finding = state.agent && state.agent.findings[0] ? state.agent.findings[0] : null;
    state.result = null;
    state.selNode = null;
    $("app").classList.remove("side-open");
    renderAgents(); renderChrome(); renderCanvas();
    clear($("thread"));
    projectWelcome(fresh);
  }

  function inventorySections(b, inv) {
    const groups = {};
    for (const f of inv.files) (groups[f.kind] = groups[f.kind] || []).push(f);
    const secs = el("div", "sections");
    for (const kind of ["skill", "mcp", "manifest", "prompt", "deps", "script", "other"]) {
      const list = groups[kind];
      if (!list) continue;
      const iconFor = { skill: "note", mcp: "tool", manifest: "code", prompt: "doc", deps: "data", script: "code", other: "doc" }[kind];
      secs.appendChild(fold(KIND_LABEL[kind], iconFor, (body) => {
        if (kind === "skill") inv.skills.forEach((s) => body.appendChild(rich(`\`${s.name}\`: ${s.description || "no description"}`)));
        if (kind === "mcp") inv.servers.forEach((s) => body.appendChild(rich(`\`${s.name}\` runs ${s.package ? "`" + s.package + "`" : "an unknown command"}${s.pinned_version ? `, pinned to ${s.pinned_version}` : ", not pinned to a version"}${s.auto_approve ? ". Its tools are approved automatically." : "."}`)));
        if (kind === "deps") {
          const loose = inv.dependencies.filter((d) => !d.pinned);
          body.appendChild(el("p", "", loose.length ? `Not pinned to an exact version: ${loose.slice(0, 12).map((d) => d.name).join(", ")}${loose.length > 12 ? " and more" : ""}.` : "Every listed dependency is pinned to an exact version."));
        }
        const ul = el("div", "file-list");
        list.forEach((f) => ul.appendChild(el("span", f.hidden ? "hid" : "", f.path)));
        body.appendChild(ul);
      }, { cls: "sec", hint: kind === "other" ? "" : undefined }));
    }
    b.appendChild(secs);
  }

  function projectWelcome(fresh) {
    const p = state.project;
    const box = el("div", "hello");
    const mark = el("div", "mark"); mark.appendChild(icon("data"));
    box.appendChild(mark);
    box.appendChild(el("h1", "", p.name));
    box.appendChild(el("p", "", "Static security review of an agent configuration."));
    $("thread").appendChild(box);
    const inv = p.inventory;
    const b = say(fresh ? "Files analyzed." : "Review contents.", inv.hidden ? "Secrets found in these files were masked." : "");
    inventorySections(b, inv);
    (inv.notes || []).filter((n) => !/hidden/.test(n)).forEach((n) => b.appendChild(el("p", "sub", n)));
    const auto = p.auto_findings || [];
    if (p.state !== "confirmed") {
      if (auto.length) {
        const a2 = say("Flagged automatically:");
        findingCards(a2, auto);
      } else if (fresh) say("Nothing flagged from configuration alone. The full analysis needs the agent's tools and data sources.");
    }
    projectNext();
  }

  function projectNext() {
    const p = state.project;
    const llm = (state.overview && state.overview.llm) || {};
    if (p.state === "discovered") {
      if (llm.mode === "fake" || !llm.model) {
        const b = say("Next, describe the agent: its tools, what each one can do, and which data comes from outside.", "Analysis runs once you confirm the description.");
        actions(b, [["Write description", () => openDraftEditor(true), "code"]]);
        return;
      }
      const b = say(
        "Next, AEGIS drafts the agent description: its tools, what each one can do, and which data comes from outside.",
        `The files above are sent to ${llm.model} with secrets masked. Analysis runs only after you confirm.`,
      );
      actions(b, [["Generate draft", draftProject, "eye"], ["Write it manually", () => openDraftEditor(true), "code"]]);
    } else if (p.state === "drafted") {
      draftSummary();
    } else {
      const f = (p.findings || []);
      const b = say(f.length ? `The review flagged ${words(f.length)} ${plural(f.length, "[[route]]", "routes")}.` : "No risky routes found.");
      if (f.length) findingCards(b, state.agent.findings);
      actions(b, [["Show the graph", () => openCanvas("graph"), "map"], ["Show the description", () => openCanvas("manifest"), "code"]]);
    }
  }

  async function draftProject() {
    const b = aiMsg();
    const work = el("div", "working");
    const dots = el("i", ""); dots.append(el("b"), el("b"), el("b"));
    work.append(document.createTextNode("Drafting the agent description"), dots);
    b.appendChild(work);
    try {
      const data = await api(`/api/projects/${encodeURIComponent(state.project.id)}/draft`, {});
      b.parentElement.remove();
      state.project = data;
      state.agent = data.view;
      renderAgents(); renderCanvas();
      draftSummary();
    } catch (e) { work.remove(); b.appendChild(rich(e.message)); if (e.hint) b.appendChild(rich(e.hint, "p", "sub")); }
  }

  function draftSummary() {
    const p = state.project;
    const d = p.draft || {};
    const tools = d.tools || [];
    const b = say("Draft ready. Review it, then confirm to run the analysis.");
    const secs = el("div", "sections");
    const cls = (c) => tools.filter((t) => t.tool_class === c);
    for (const [c, title, ic] of [["egress", "Tools that send data out", "globe"], ["write", "Tools that change things", "tool"], ["read", "Tools that read data", "search"]]) {
      const list = cls(c);
      if (!list.length) continue;
      secs.appendChild(fold(title, ic, (body) => list.forEach((t) => body.appendChild(rich(`\`${t.name}\`: ${t.description || "no description"}${t.requires_approval ? " A person approves each call." : ""}`))), { cls: "sec", open: c === "egress" }));
    }
    const sources = d.data_sources || [];
    if (sources.length) secs.appendChild(fold("Data it can see", "data", (body) => sources.forEach((s) => body.appendChild(rich(`\`${s.name}\`: ${s.trust === "untrusted" ? "[[untrusted]], " : ""}${s.sensitivity} data.`))), { cls: "sec" }));
    if ((p.draft_notes || []).length) secs.appendChild(fold("Notes from the draft", "note", (body) => p.draft_notes.forEach((n) => body.appendChild(el("p", "", n))), { cls: "sec" }));
    if (!tools.length) b.appendChild(el("p", "sub", "The draft has no tools yet. Add them in the editor if you know them."));
    b.appendChild(secs);
    actions(b, [["Confirm and review", () => confirmProject(p.draft), "shield"], ["Edit the draft", () => openDraftEditor(false), "code"]]);
  }

  async function confirmProject(manifest) {
    try {
      const data = await api(`/api/projects/${encodeURIComponent(state.project.id)}/confirm`, { manifest });
      state.project = data;
      state.agent = data.view;
      state.finding = state.agent.findings[0] || null;
      renderAgents(); renderChrome(); renderCanvas();
      openCanvas("graph");
      projectNext();
    } catch (e) { say(e.message, e.hint || ""); openDraftEditor(false); }
  }

  function openDraftEditor(blank) {
    const p = state.project;
    const draft = blank || !p.draft ? (p.partial || { system_prompt: "", tools: [], data_sources: [] }) : p.draft;
    const box = clear($("code"));
    $("manifest-path").textContent = `${p.name}, draft description (edit, then confirm)`;
    const li = el("li", "editor-row");
    const ta = el("textarea", "draft-editor");
    ta.spellcheck = false;
    ta.value = JSON.stringify(draft, null, 2);
    const err = el("p", "editor-error", "");
    const bar = el("div", "inline-actions");
    const ok = withIcon("button", "pill-btn primary", "shield", "Confirm and review");
    ok.addEventListener("click", () => {
      let parsed;
      try { parsed = JSON.parse(ta.value); } catch (e) { err.textContent = `This is not valid JSON yet: ${e.message}`; return; }
      err.textContent = "";
      confirmProject(parsed);
    });
    const cancel = el("button", "pill-btn", "Cancel");
    cancel.addEventListener("click", () => renderManifest());
    bar.append(ok, cancel);
    li.append(ta, err, bar);
    box.appendChild(li);
    openCanvas("manifest");
    ta.focus();
  }

  async function signOut() {
    try { await api("/api/auth/signout", {}); } catch (e) { /* signing out locally anyway */ }
    try { sessionStorage.removeItem("aegis-studio-session"); } catch (e) { /* blocked */ }
    toLogin("?signout=1");
  }

  // ---- menus, dialogs, palette, toasts ----------------------------------------------------------------------
  function toast(message, kind) {
    const t = $("toast");
    t.textContent = message;
    t.className = `toast${kind ? " " + kind : ""}`;
    t.hidden = false;
    clearTimeout(toast.timer);
    toast.timer = setTimeout(() => { t.hidden = true; }, 3200);
  }

  function openMenu(anchor, items) {
    const m = clear($("menu"));
    items.forEach((it) => {
      if (it === "-") { m.appendChild(el("div", "menu-sep")); return; }
      const [label, ic, fn, danger] = it;
      const b = withIcon("button", `menu-item${danger ? " danger" : ""}`, ic, label);
      b.setAttribute("role", "menuitem");
      b.addEventListener("click", () => { closeMenu(); fn(); });
      m.appendChild(b);
    });
    m.hidden = false;
    const r = anchor.getBoundingClientRect();
    const w = 220;
    m.style.left = `${Math.max(8, Math.min(r.left, window.innerWidth - w - 8))}px`;
    const below = r.bottom + 6;
    m.style.top = `${below + m.offsetHeight > window.innerHeight ? Math.max(8, r.top - m.offsetHeight - 6) : below}px`;
    m.querySelector("button").focus();
  }
  function closeMenu() { $("menu").hidden = true; }

  function openModal(title, build, opts) {
    const back = $("modal");
    const box = clear($("modal-box"));
    box.className = `modal${opts && opts.wide ? " wide" : ""}`;
    const head = el("div", "modal-head");
    head.appendChild(el("h2", "", title));
    const x = el("button", "icon-btn"); x.appendChild(icon("close")); x.setAttribute("aria-label", "Close"); x.addEventListener("click", closeModal);
    head.appendChild(x);
    box.appendChild(head);
    const body = el("div", "modal-body");
    box.appendChild(body);
    build(body, box);
    back.hidden = false;
    (box.querySelector("input") || box.querySelector(".modal-foot button:last-child") || x).focus();
  }
  function closeModal() { $("modal").hidden = true; }

  function confirmDialog(title, message, actionLabel, onConfirm) {
    openModal(title, (body, box) => {
      body.appendChild(el("p", "", message));
      const foot = el("div", "modal-foot");
      const cancel = el("button", "pill-btn", "Cancel");
      cancel.addEventListener("click", closeModal);
      const go = el("button", "pill-btn danger", actionLabel);
      go.addEventListener("click", () => { closeModal(); onConfirm(); });
      foot.append(cancel, go);
      box.appendChild(foot);
    });
  }

  const SHORTCUTS = [["Ctrl K", "Search and commands"], ["/", "Focus the message box with a command"], ["Ctrl \\", "Show or hide the canvas"], ["Ctrl B", "Collapse the sidebar"], ["Enter", "Send a message"], ["Shift Enter", "New line"], ["Esc", "Close a dialog or panel"]];

  function openSettings() {
    const o = state.overview || {};
    const llm = o.llm || {};
    openModal("Settings", (body) => {
      const section = (title, rows) => {
        body.appendChild(el("h3", "set-h", title));
        const dl = el("dl", "set-list");
        rows.forEach(([k, v]) => { dl.appendChild(el("dt", "", k)); dl.appendChild(el("dd", "", v)); });
        body.appendChild(dl);
      };
      section("Account", [["Name", state.me ? state.me.display : ""], ["Sign-in", state.me && state.me.provider === "github" ? "GitHub" : "Workspace account"]]);
      const off = llm.mode === "fake";
      section("AI model", off ? [["Status", "Not configured"]] : [["Provider", llm.provider || "Not configured"], ["Model", llm.model || "Not configured"], ["Status", llm.key_set ? "Ready" : "Access key missing"]]);
      section("Workspace", [["Version", o.aegis || ""], ["Data", "Stored on this device"]]);
      companySection(body);
    });
  }

  // Company admin: enroll this machine with the company's AEGIS Admin server, then reviews are sent there.
  async function companySection(body) {
    body.appendChild(el("h3", "set-h", "Company admin"));
    const box = el("div", "company-box");
    body.appendChild(box);
    let st;
    try { st = await api("/api/admin-link"); } catch (e) { box.appendChild(el("p", "", e.message)); return; }
    if (st.connected) {
      const dl = el("dl", "set-list");
      const rows = [["Company", st.company || st.url], ["Server", st.url], ["This machine", `${st.device_name}, ${st.site}, ${st.team}`], ["Last sent", st.last_sync ? new Date(st.last_sync).toLocaleString() : "Not yet"]];
      if (st.last_error) rows.push(["Last problem", st.last_error]);
      rows.forEach(([k, v]) => { dl.appendChild(el("dt", "", k)); dl.appendChild(el("dd", "", v)); });
      box.appendChild(dl);
      box.appendChild(el("p", "company-note", "Every review on this machine, with its findings, is sent to this server after each change."));
      const row = el("div", "inline-actions");
      const syncBtn = withIcon("button", "pill-btn primary", "send", "Send now");
      syncBtn.addEventListener("click", async () => { syncBtn.disabled = true; try { await api("/api/admin-link/sync", {}); toast("Sent to the company server"); openSettings(); } catch (e) { toast(e.message, "bad"); syncBtn.disabled = false; } });
      const off = el("button", "pill-btn", "Disconnect");
      off.addEventListener("click", () => confirmDialog("Disconnect from company", "This machine will stop sending reviews. An administrator can remove it from the dashboard.", "Disconnect", async () => { await api("/api/admin-link/disconnect", {}); toast("Disconnected"); }));
      row.append(syncBtn, off);
      box.appendChild(row);
      return;
    }
    box.appendChild(el("p", "company-note", "Connect this machine to your company's AEGIS Admin. Your administrator gives you the server address and an enrollment token."));
    const field = (label, ph, type) => { const w = el("label", "field-row"); w.appendChild(el("span", "", label)); const i = el("input"); i.placeholder = ph; if (type) i.type = type; w.appendChild(i); box.appendChild(w); return i; };
    const url = field("Server address", "https://aegis-admin.example.com");
    const token = field("Enrollment token", "aegis_enroll_...", "password");
    const name = field("Machine name", "Leave empty to use this computer's name");
    const site = field("Site", "For example Tunis office");
    const team = field("Team", "For example Engineering");
    const go = withIcon("button", "pill-btn primary", "globe", "Connect");
    go.addEventListener("click", async () => {
      if (!url.value.trim() || !token.value.trim()) { toast("Enter the server address and the token.", "bad"); return; }
      go.disabled = true;
      try {
        await api("/api/admin-link/connect", { url: url.value, token: token.value, name: name.value, site: site.value, team: team.value });
        toast("Connected. Reviews are now sent to your company.");
        openSettings();
      } catch (e) { toast(e.message, "bad"); go.disabled = false; }
    });
    const row = el("div", "inline-actions"); row.appendChild(go); box.appendChild(row);
  }

  function openShortcuts() {
    openModal("Keyboard shortcuts", (body) => {
      const dl = el("dl", "set-list keys-list");
      SHORTCUTS.forEach(([k, v]) => { const dt = el("dt", ""); k.split(" ").forEach((p) => dt.appendChild(el("kbd", "", p))); dl.append(dt, el("dd", "", v)); });
      body.appendChild(dl);
    });
  }

  function paletteEntries() {
    const out = [["Home", "home", () => home(), "Navigate"], ["New review", "plus", newReview, "Navigate"], ["Settings", "gear", openSettings, "Navigate"], ["Keyboard shortcuts", "keys", openShortcuts, "Navigate"]];
    for (const p of (state.overview && state.overview.projects) || []) out.push([p.name, "data", () => openProject(p.id), "Reviews"]);
    for (const a of (state.overview && state.overview.agents) || []) out.push([a.agent_id, "agent", () => selectAgent(a.agent_id), "Sample agents"]);
    for (const [c, d, ic] of ALL_COMMANDS) out.push([`${c}  ${d}`, ic, () => send(c), "Commands"]);
    return out;
  }
  function openPalette() {
    openModal("Search", (body) => {
      const input = el("input", "palette-input");
      input.placeholder = "Search reviews, agents and commands";
      input.setAttribute("aria-label", "Search");
      const list = el("div", "palette-list");
      body.append(input, list);
      const all = paletteEntries();
      let at = 0;
      let shown = all;
      const draw = () => {
        clear(list);
        let group = "";
        shown.slice(0, 40).forEach(([label, ic, fn, g], i) => {
          if (g !== group) { group = g; list.appendChild(el("div", "palette-group", g)); }
          const b = withIcon("button", `palette-item${i === at ? " on" : ""}`, ic, label);
          b.addEventListener("click", () => { closeModal(); fn(); });
          list.appendChild(b);
        });
        if (!shown.length) list.appendChild(el("div", "palette-empty", "No results"));
      };
      input.addEventListener("input", () => {
        const q = input.value.toLowerCase().split(/\s+/).filter(Boolean);
        shown = all.filter(([label, , , g]) => q.every((w) => `${label} ${g}`.toLowerCase().includes(w)));
        at = 0;
        draw();
      });
      input.addEventListener("keydown", (e) => {
        if (e.key === "ArrowDown") { at = Math.min(at + 1, Math.min(shown.length, 40) - 1); draw(); e.preventDefault(); }
        else if (e.key === "ArrowUp") { at = Math.max(at - 1, 0); draw(); e.preventDefault(); }
        else if (e.key === "Enter" && shown[at]) { closeModal(); shown[at][2](); }
      });
      draw();
    }, { wide: true });
  }

  function exportReview() {
    const p = state.project;
    if (!p) return;
    const payload = {
      review: p.name,
      created: p.created,
      confirmed: p.confirmed_at || null,
      status: p.state,
      description: p.confirmed || p.draft || null,
      findings: (p.state === "confirmed" ? p.findings : p.auto_findings || []).map((f) => ({
        id: f.finding_id, title: f.title, severity: f.severity, status: f.status, class: f.flaw_class,
        route: f.path.map((n) => n.ref), explanation: f.explanation,
      })),
      generated_by: `AEGIS Studio ${(state.overview && state.overview.aegis) || ""}`.trim(),
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${p.name.replace(/[^A-Za-z0-9_-]+/g, "-").replace(/^-|-$/g, "") || "review"}-aegis.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    toast("Review exported");
  }

  function deleteReview() {
    const p = state.project;
    if (!p) return;
    confirmDialog("Delete review", `"${p.name}" and its stored files will be permanently deleted. This cannot be undone.`, "Delete", async () => {
      try {
        await api(`/api/projects/${encodeURIComponent(p.id)}/delete`, {});
        toast("Review deleted");
        await refresh();
        home();
      } catch (e) { toast(e.message, "bad"); }
    });
  }

  function moreMenu() {
    if (!state.project) return;
    openMenu($("more-btn"), [
      ["Export as JSON", "download", exportReview],
      ["Show description", "code", () => openCanvas("manifest")],
      "-",
      ["Delete review", "trash", deleteReview, true],
    ]);
  }

  function userMenu(anchor) {
    openMenu(anchor, [
      ["Settings", "gear", openSettings],
      ["Company admin", "globe", openSettings],
      ["Keyboard shortcuts", "keys", openShortcuts],
      "-",
      ["Sign out", "logout", signOut],
    ]);
  }

  function setTitle() {
    const name = state.project ? state.project.name : state.agent ? state.agent.agent_id : "";
    document.title = name ? `${name} | AEGIS Studio` : "AEGIS Studio";
  }

  // ---- tabs, composer, keys -----------------------------------------------------------------------------
  function setTab(name, reload) {
    state.tab = name;
    document.querySelectorAll("#ctabs button").forEach((b) => b.classList.toggle("on", b.dataset.tab === name));
    document.querySelectorAll(".cview").forEach((v) => v.classList.toggle("on", v.id === `view-${name}`));
    if (name === "graph") requestAnimationFrame(renderGraph);
    if (name === "report" && (reload || !$("report-frame").getAttribute("src"))) {
      $("report-frame").setAttribute("src", `/report?t=${encodeURIComponent(state.token)}&s=${encodeURIComponent(state.session)}&n=${Date.now()}`);
    }
  }
  function slashMatches() {
    const v = $("input").value;
    if (!v.startsWith("/") || /\s/.test(v)) return [];
    return ALL_COMMANDS.filter(([c]) => c.startsWith(v.toLowerCase()));
  }
  function drawSlash() {
    const box = $("slash");
    const list = slashMatches();
    if (!list.length) { box.hidden = true; return; }
    state.slashAt = Math.min(state.slashAt, list.length - 1);
    clear(box);
    list.forEach(([c, d, ic], i) => {
      const row = el("div", i === state.slashAt ? "on" : "");
      row.append(icon(ic), el("b", "", c), el("span", "", d));
      row.addEventListener("mousedown", (e) => { e.preventDefault(); $("input").value = c + " "; box.hidden = true; $("input").focus(); });
      box.appendChild(row);
    });
    box.hidden = false;
  }
  function grow() { const t = $("input"); t.style.height = "auto"; t.style.height = Math.min(t.scrollHeight, 180) + "px"; }
  function setRail(on) {
    $("app").classList.toggle("rail", on);
    $("rail-toggle").title = on ? "Expand the sidebar" : "Collapse the sidebar";
    store("aegis-studio-rail", on ? "1" : "0");
    requestAnimationFrame(renderGraph);
  }

  function bind() {
    document.querySelectorAll("#ctabs button").forEach((b) => b.addEventListener("click", () => setTab(b.dataset.tab, b.dataset.tab === "report")));
    document.querySelectorAll("#progress button").forEach((b) => b.addEventListener("click", () => stageClick(b.dataset.stage)));
    $("canvas-toggle").addEventListener("click", toggleCanvas);
    $("search-btn").addEventListener("click", openPalette);
    $("more-btn").addEventListener("click", moreMenu);
    $("modal").addEventListener("mousedown", (e) => { if (e.target === $("modal")) closeModal(); });
    document.addEventListener("mousedown", (e) => { if (!$("menu").hidden && !e.target.closest("#menu") && !e.target.closest(".user-btn") && !e.target.closest("#more-btn")) closeMenu(); });
    $("canvas-close").addEventListener("click", closeCanvas);
    $("scrim").addEventListener("click", closeCanvas);
    $("side-toggle").addEventListener("click", () => $("app").classList.toggle("side-open"));
    $("rail-toggle").addEventListener("click", () => setRail(!$("app").classList.contains("rail")));
    document.querySelector(".brand > i").addEventListener("click", () => home());
    document.querySelector(".brand > i").title = "Home";
    $("trace-play").addEventListener("click", () => { if (state.result) replay(); });
    $("trace-expand").addEventListener("click", () => {
      const items = [...$("steps").children];
      const open = !items.every((li) => li.classList.contains("open"));
      items.forEach((li) => li.classList.toggle("open", open));
      $("trace-expand").textContent = open ? "Collapse steps" : "Expand steps";
    });
    $("fold-all").addEventListener("click", () => document.querySelectorAll("#code li.top").forEach((li) => { if (li.nextElementSibling && !li.nextElementSibling.classList.contains("top")) setFold(li, true); }));
    $("unfold-all").addEventListener("click", () => document.querySelectorAll("#code li.top").forEach((li) => setFold(li, false)));
    document.addEventListener("click", (e) => { if (!e.target.closest(".term") && !e.target.closest("#pop")) $("pop").hidden = true; });
    $("thread").addEventListener("scroll", () => { $("pop").hidden = true; });
    bindResizer();
    const input = $("input");
    input.addEventListener("input", () => { state.slashAt = 0; grow(); drawSlash(); });
    input.addEventListener("keydown", (e) => {
      const open = !$("slash").hidden;
      if (open && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
        e.preventDefault();
        state.slashAt = Math.max(0, state.slashAt + (e.key === "ArrowDown" ? 1 : -1));
        drawSlash();
        return;
      }
      if (open && (e.key === "Tab" || (e.key === "Enter" && !e.shiftKey))) {
        const pick = slashMatches()[state.slashAt];
        if (pick && input.value.trim() !== pick[0]) { e.preventDefault(); input.value = pick[0] + " "; $("slash").hidden = true; return; }
      }
      if (e.key === "Escape") { $("slash").hidden = true; return; }
      if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); $("composer").requestSubmit(); }
    });
    $("composer").addEventListener("submit", (e) => {
      e.preventDefault();
      const v = input.value;
      if (!v.trim() || state.busy) return;
      input.value = ""; grow(); $("slash").hidden = true;
      send(v);
    });
    if (window.ResizeObserver) new ResizeObserver(() => { if (state.tab === "graph") renderGraph(); }).observe($("graph-wrap"));
    document.addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); openPalette(); }
      else if (e.key === "Escape" && (!$("modal").hidden || !$("menu").hidden)) { closeModal(); closeMenu(); }
      else if (!$("modal").hidden) { /* a dialog is open: leave keys to it */ }
      else if ((e.ctrlKey || e.metaKey) && e.key === "\\") { e.preventDefault(); toggleCanvas(); }
      else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "b") { e.preventDefault(); setRail(!$("app").classList.contains("rail")); }
      else if (e.key === "Escape") { $("pop").hidden = true; if (narrow() && !$("app").classList.contains("no-canvas")) closeCanvas(); }
      else if (e.key === "/" && !["INPUT", "TEXTAREA"].includes(document.activeElement.tagName)) { e.preventDefault(); input.focus(); input.value = "/"; drawSlash(); }
    });
  }

  async function start() {
    hydrateIcons(document);
    renderAbout();
    state.token = readToken();
    bind();
    if (store("aegis-studio-rail") === "1") setRail(true);
    if (narrow()) closeCanvas(); else $("canvas-toggle").classList.add("on");
    if (!state.token) {
      clear($("thread"));
      say("This session has ended. Reopen AEGIS Studio to continue.");
      $("link").className = "link down"; $("link-text").textContent = "No key";
      return;
    }
    state.session = readSession();
    if (!state.session) { toLogin(); return; }
    try { state.me = await api("/api/me"); } catch (e) { return; }
    renderUser();
    connectEvents();
    await refresh();
    home();
    $("input").focus();
  }

  function renderUser() {
    const foot = document.querySelector(".side-foot");
    let row = $("user-row");
    if (!row) { row = el("div", "user-row"); row.id = "user-row"; foot.prepend(row); }
    clear(row);
    const btn = el("button", "user-btn");
    btn.setAttribute("aria-label", "Account menu");
    const initials = state.me.display.split(/\s+/).map((w) => w[0] || "").join("").slice(0, 2).toUpperCase() || "A";
    btn.append(el("span", "avatar", initials), el("span", "who", state.me.display), icon("more"));
    btn.title = state.me.provider === "github" ? "Signed in with GitHub" : "Signed in";
    btn.addEventListener("click", () => userMenu(btn));
    row.appendChild(btn);
  }

  function home() {
    state.project = null; state.agent = null; state.agentId = null; state.finding = null;
    renderAgents(); renderChrome(); renderCanvas();
    clear($("thread"));
    const box = el("div", "hello");
    const mark = el("div", "mark"); mark.appendChild(icon("logo"));
    box.appendChild(mark);
    const first = (state.me && state.me.display || "").split(" ")[0];
    box.appendChild(el("h1", "", first ? `Welcome, ${first}` : "Welcome"));
    box.appendChild(el("p", "", "Security review for the AI agents your team builds. AEGIS maps where untrusted content can reach privileged actions, flags the risky routes and drafts least-privilege fixes."));
    $("thread").appendChild(box);
    const b = say("Where do you want to start?");
    const cards = el("div", "cards");
    const option = (ic, title, sub, fn) => {
      const c = el("div", "card option");
      c.tabIndex = 0;
      c.appendChild(icon(ic));
      const mid = el("div", "");
      mid.append(el("div", "ttl", title), el("div", "sm", sub));
      c.append(mid, el("span", ""));
      c.addEventListener("click", fn);
      c.addEventListener("keydown", (e) => { if (e.key === "Enter") fn(); });
      cards.appendChild(c);
    };
    option("data", "Review a repository", "Analyze skills, MCP configurations, prompts and dependencies", newReview);
    option("note", "Paste a skill or a config", "AEGIS detects the format and starts a review", () => { $("input").focus(); $("input").placeholder = "Paste a SKILL.md, an MCP configuration, a manifest or a prompt"; });
    const recent = ((state.overview && state.overview.projects) || [])[0];
    if (recent) option("search", `Continue "${recent.name}"`, recent.state === "confirmed" ? "Reviewed" : "Waiting for you", () => openProject(recent.id));
    option("agent", "Explore a sample agent", "Walk through mapping, proof, remediation and re-testing end to end", () => {
      const agents = (state.overview && state.overview.agents) || [];
      const pick = agents.find((a) => a.registered && a.counts.confirmed) || agents.find((a) => a.registered) || agents[0];
      if (pick) selectAgent(pick.agent_id);
    });
    b.appendChild(cards);
  }

  document.addEventListener("DOMContentLoaded", start);
})();
