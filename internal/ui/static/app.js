"use strict";

// Scan text (sudoers lines, file names) is untrusted: it only ever reaches
// the page through textContent, never innerHTML.

const COLOR = {
  ink: "#10141c", node: "#18202d", line: "#3d4a60", text: "#d7dde8", muted: "#8e99ad",
  route: "#ffb347", root: "#ff6b6b", user: "#7cc4a4", group: "#c9a8f0", file: "#79b8ff",
  "iam-user": "#f2a7c3", "iam-role": "#f2a7c3", ec2: "#c8b6a6",
};
const ACCOUNTS = ["user", "iam-user", "iam-role"]; // kinds an attacker can start from
const AWS_KINDS = ["iam-user", "iam-role", "ec2", "aws-admin"];
const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
const $ = (id) => document.getElementById(id);
const canvas = $("graph");
const ctx = canvas.getContext("2d");

const S = {
  nodes: [], links: [], byId: new Map(), byName: new Map(), linkByKey: new Map(),
  hostCenter: new Map(), multiHost: false,
  view: { x: 0, y: 0, k: 1 }, w: 0, h: 0, dpr: 1,
  alpha: 1, dirty: true,
  route: null, routeKeys: new Set(), routeNodes: new Set(), routeStart: 0,
  selected: null, hover: null,
  showPossible: true, showEveryone: false,
};

// ---------- small DOM helper ----------

function el(tag, props, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (k === "onclick") e.addEventListener("click", v);
    else if (k === "class") e.className = v;
    else e.setAttribute(k, v);
  }
  for (const c of children) if (c != null) e.append(c);
  return e;
}

// ---------- data ----------

function name(n) {
  if (!S.multiHost) return n.label;
  return n.kind === "file" ? `${n.host}:${n.label}` : `${n.host}/${n.label}`;
}
function shortName(n) {
  return n.kind === "file" ? n.label.split("/").pop() : name(n);
}
function kindName(n) {
  if (n.kind === "aws-admin") return "Full control";
  if (n.isRoot) return "Root account";
  return { user: "Account", group: "Group", file: "File", "iam-user": "IAM user", "iam-role": "IAM role", ec2: "EC2 instance" }[n.kind] || n.kind;
}
function where(n) { return AWS_KINDS.includes(n.kind) ? `of AWS account ${n.host}` : `on ${n.host}`; }
function resolve(text) {
  return S.byName.get(text.trim().toLowerCase()) || null;
}

function build(data) {
  const hosts = [...new Set(data.nodes.map((n) => n.host))].sort();
  S.multiHost = hosts.length > 1;
  hosts.forEach((h, i) => {
    const a = (i / hosts.length) * Math.PI * 2;
    S.hostCenter.set(h, S.multiHost ? { x: Math.cos(a) * 520, y: Math.sin(a) * 520 } : { x: 0, y: 0 });
  });
  data.nodes.forEach((n, i) => {
    const c = S.hostCenter.get(n.host);
    const a = i * 2.39996; // golden angle: an even spiral, the same on every load
    const r = 40 + 18 * Math.sqrt(i);
    const node = {
      ...n, isRoot: n.kind === "user" && n.label === "root" || n.kind === "aws-admin",
      x: c.x + Math.cos(a) * r, y: c.y + Math.sin(a) * r, vx: 0, vy: 0, pinned: false,
      out: [], in: [],
    };
    S.nodes.push(node);
    S.byId.set(n.id, node);
    S.byName.set(name(node).toLowerCase(), node);
    S.byName.set(n.id.toLowerCase(), node);
  });
  for (const e of data.edges) {
    const key = `${e.from}|${e.to}`;
    let l = S.linkByKey.get(key);
    if (!l) {
      l = { key, source: S.byId.get(e.from), target: S.byId.get(e.to), edges: [] };
      if (!l.source || !l.target) continue;
      S.linkByKey.set(key, l);
      S.links.push(l);
    }
    l.edges.push(e);
    l.source.out.push(e);
    l.target.in.push(e);
  }
  for (const l of S.links) {
    l.possible = l.edges.every((e) => e.possible);
    l.everyone = l.target.label === "(everyone)" && l.edges.every((e) => e.type === "MemberOf");
    l.label = [...new Set(l.edges.map((e) => e.type))].join(", ");
  }
  return hosts;
}

function shown(l) {
  if (S.routeKeys.has(l.key)) return true;
  if (!S.showEveryone && l.everyone) return false;
  if (!S.showPossible && l.possible) return false;
  return true;
}

// ---------- layout: a small force simulation ----------

function tick() {
  const a = S.alpha, ns = S.nodes;
  for (let i = 0; i < ns.length; i++) {
    const p = ns[i];
    for (let j = i + 1; j < ns.length; j++) {
      const q = ns[j];
      let dx = q.x - p.x, dy = q.y - p.y;
      const d = Math.hypot(dx, dy) || 1;
      const f = (60000 * a) / (d * d * d); // force 60000/d², times the unit vector (dx/d)
      dx *= f; dy *= f;
      p.vx -= dx; p.vy -= dy; q.vx += dx; q.vy += dy;
    }
  }
  for (const l of S.links) {
    if (!shown(l)) continue;
    const p = l.source, q = l.target;
    const dx = q.x - p.x, dy = q.y - p.y;
    const d = Math.hypot(dx, dy) || 1;
    const f = ((d - 110) * 0.08 * a) / d;
    p.vx += dx * f; p.vy += dy * f; q.vx -= dx * f; q.vy -= dy * f;
  }
  for (const n of ns) {
    const c = S.hostCenter.get(n.host);
    n.vx += (c.x - n.x) * 0.02 * a;
    n.vy += (c.y - n.y) * 0.02 * a;
    if (n.pinned) { n.vx = n.vy = 0; continue; }
    n.vx *= 0.6; n.vy *= 0.6;
    n.x += Math.max(-30, Math.min(30, n.vx));
    n.y += Math.max(-30, Math.min(30, n.vy));
  }
  S.alpha *= 0.985;
  S.dirty = true;
}

function reheat(to) { S.alpha = Math.max(S.alpha, to); }

// ---------- drawing ----------

function radius(n) {
  if (n.isRoot) return 17;
  return { group: 13, user: 12, file: 11 }[n.kind] || 11;
}
function colorOf(n) { return n.isRoot ? COLOR.root : COLOR[n.kind] || COLOR.muted; }

function routeProgress(now) {
  if (!S.route || reduceMotion) return 1;
  return Math.min(1, (now - S.routeStart) / (280 * S.route.length));
}

function draw(now) {
  const { w, h, dpr, view } = S;
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.fillStyle = COLOR.ink;
  ctx.fillRect(0, 0, w, h);

  const step = 36 * view.k; // a faint grid that moves with the graph
  if (step > 12) {
    ctx.fillStyle = "#1a2130";
    const ox = ((view.x % step) + step) % step, oy = ((view.y % step) + step) % step;
    for (let x = ox; x < w; x += step) for (let y = oy; y < h; y += step) ctx.fillRect(x, y, 1.5, 1.5);
  }

  ctx.translate(view.x, view.y);
  ctx.scale(view.k, view.k);
  const routing = S.route !== null;
  const progress = routeProgress(now);

  for (const l of S.links) {
    if (shown(l) && !S.routeKeys.has(l.key)) drawLink(l, routing ? 0.16 : 1, false, 1);
  }
  if (routing) {
    S.route.forEach((e, i) => {
      const l = S.linkByKey.get(`${e.from}|${e.to}`);
      const t = Math.max(0, Math.min(1, progress * S.route.length - i));
      if (l && t > 0) drawLink(l, 1, true, t);
    });
  }
  for (const n of S.nodes) drawNode(n, routing && !S.routeNodes.has(n.id));
  return progress < 1;
}

function drawLink(l, alpha, onRoute, t) {
  const p = l.source, q = l.target;
  const dx = q.x - p.x, dy = q.y - p.y;
  const d = Math.hypot(dx, dy) || 1, ux = dx / d, uy = dy / d;
  const r0 = radius(p) + 3, r1 = radius(q) + 5;
  const x0 = p.x + ux * r0, y0 = p.y + uy * r0;
  const len = Math.max(0, d - r0 - r1) * t;
  const x1 = x0 + ux * len, y1 = y0 + uy * len;
  const near = S.selected && (p === S.selected || q === S.selected);

  ctx.globalAlpha = alpha;
  ctx.strokeStyle = onRoute ? COLOR.route : near ? COLOR.muted : COLOR.line;
  ctx.fillStyle = ctx.strokeStyle;
  ctx.lineWidth = onRoute ? 3 : near ? 1.8 : 1.3;
  ctx.setLineDash(l.possible ? [6, 5] : []);
  ctx.beginPath();
  ctx.moveTo(x0, y0);
  ctx.lineTo(x1, y1);
  ctx.stroke();
  ctx.setLineDash([]);

  if (t >= 1) {
    const s = onRoute ? 9 : 7;
    ctx.beginPath();
    ctx.moveTo(x1, y1);
    ctx.lineTo(x1 - ux * s - uy * s * 0.55, y1 - uy * s + ux * s * 0.55);
    ctx.lineTo(x1 - ux * s + uy * s * 0.55, y1 - uy * s - ux * s * 0.55);
    ctx.closePath();
    ctx.fill();
  }
  if (t >= 1 && (onRoute || near || (S.view.k > 1.3 && !S.route))) {
    const mx = (x0 + x1) / 2, my = (y0 + y1) / 2;
    ctx.font = "11px system-ui, sans-serif";
    const tw = ctx.measureText(l.label).width;
    ctx.fillStyle = COLOR.ink;
    ctx.fillRect(mx - tw / 2 - 4, my - 8, tw + 8, 16);
    ctx.fillStyle = onRoute ? COLOR.route : COLOR.muted;
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(l.label, mx, my);
  }
  ctx.globalAlpha = 1;
}

function drawNode(n, dim) {
  const r = radius(n), color = colorOf(n);
  ctx.globalAlpha = dim ? 0.28 : 1;
  if (n === S.selected || S.routeNodes.has(n.id)) {
    ctx.beginPath();
    ctx.arc(n.x, n.y, r + 5, 0, Math.PI * 2);
    ctx.strokeStyle = n === S.selected ? COLOR.text : COLOR.route;
    ctx.lineWidth = 2;
    ctx.stroke();
  }
  ctx.beginPath();
  ctx.arc(n.x, n.y, r, 0, Math.PI * 2);
  ctx.fillStyle = COLOR.node;
  ctx.fill();
  ctx.strokeStyle = color;
  ctx.lineWidth = n === S.hover ? 3 : 2;
  ctx.stroke();
  glyph(n, r, color);

  ctx.font = `${n.isRoot ? "600 " : ""}12px system-ui, sans-serif`;
  ctx.textAlign = "center";
  ctx.textBaseline = "top";
  ctx.fillStyle = n.isRoot ? COLOR.root : COLOR.text;
  ctx.fillText(shortName(n), n.x, n.y + r + 5);
  ctx.globalAlpha = 1;
}

function person(x, y, s, color) {
  ctx.fillStyle = color;
  ctx.beginPath();
  ctx.arc(x, y - s * 0.32, s * 0.3, 0, Math.PI * 2);
  ctx.fill();
  ctx.beginPath();
  ctx.arc(x, y + s * 0.62, s * 0.55, Math.PI, Math.PI * 2);
  ctx.fill();
}

function glyph(n, r, color) {
  if (n.kind === "group") {
    person(n.x - r * 0.3, n.y + r * 0.05, r * 0.62, color);
    person(n.x + r * 0.3, n.y + r * 0.05, r * 0.62, color);
  } else if (n.kind === "ec2") { // a chip
    const s = r * 0.95;
    ctx.strokeStyle = color;
    ctx.lineWidth = 1.5;
    ctx.strokeRect(n.x - s / 2, n.y - s / 2, s, s);
    ctx.fillStyle = color;
    ctx.fillRect(n.x - s / 6, n.y - s / 6, s / 3, s / 3);
  } else if (n.kind === "file") {
    const w = r * 0.85, h = r * 1.1, x = n.x - w / 2, y = n.y - h / 2, f = w * 0.35;
    ctx.strokeStyle = color;
    ctx.lineWidth = 1.5;
    ctx.beginPath();
    ctx.moveTo(x, y);
    ctx.lineTo(x + w - f, y);
    ctx.lineTo(x + w, y + f);
    ctx.lineTo(x + w, y + h);
    ctx.lineTo(x, y + h);
    ctx.closePath();
    ctx.stroke();
  } else {
    person(n.x, n.y, r * 0.8, color);
  }
}

// ---------- view ----------

function resize() {
  S.dpr = window.devicePixelRatio || 1;
  S.w = canvas.clientWidth;
  S.h = canvas.clientHeight;
  canvas.width = Math.round(S.w * S.dpr);
  canvas.height = Math.round(S.h * S.dpr);
  S.dirty = true;
}

function fit(nodes = S.nodes) {
  if (!nodes.length || !S.w) return;
  let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
  for (const n of nodes) {
    x0 = Math.min(x0, n.x); y0 = Math.min(y0, n.y);
    x1 = Math.max(x1, n.x); y1 = Math.max(y1, n.y);
  }
  const pad = 80;
  const k = Math.min(2, S.w / (x1 - x0 + pad * 2), S.h / (y1 - y0 + pad * 2));
  S.view.k = Math.max(0.2, k);
  S.view.x = S.w / 2 - ((x0 + x1) / 2) * S.view.k;
  S.view.y = S.h / 2 - ((y0 + y1) / 2) * S.view.k;
  S.dirty = true;
}

function toWorld(ev) {
  const r = canvas.getBoundingClientRect();
  return { x: (ev.clientX - r.left - S.view.x) / S.view.k, y: (ev.clientY - r.top - S.view.y) / S.view.k };
}

function hit(ev) {
  const p = toWorld(ev);
  for (let i = S.nodes.length - 1; i >= 0; i--) {
    const n = S.nodes[i];
    if (Math.hypot(n.x - p.x, n.y - p.y) <= radius(n) + 4) return n;
  }
  return null;
}

// ---------- panels ----------

function select(n) {
  S.selected = n;
  S.dirty = true;
  const box = $("details");
  box.replaceChildren();
  if (!n) { box.hidden = true; return; }
  box.hidden = false;
  box.append(
    el("h2", {}, name(n)),
    el("p", { class: "kind-line" }, `${kindName(n)} ${where(n)}`),
    el("div", { class: "actions" },
      ACCOUNTS.includes(n.kind) && !n.isRoot ? el("button", { class: "ghost", type: "button", onclick: () => routeFrom(n) }, "Route from here") : null,
      el("button", { class: "ghost", type: "button", onclick: () => { $("to").value = name(n); $("from").focus(); } }, "Route to here"),
    ),
    edgeList("What this gives an attacker", n.out, (e) => e.to),
    edgeList("Who can get here", n.in, (e) => e.from),
  );
}

function edgeList(title, edges, other) {
  const list = el("ul", { class: "edges" });
  const max = 40;
  for (const e of edges.slice(0, max)) {
    const o = S.byId.get(other(e));
    list.append(el("li", {},
      el("button", { class: "link", type: "button", onclick: () => focusNode(o) }, name(o)),
      el("div", { class: "tags" }, el("span", { class: "tag" }, e.type), statusTag(e)),
      el("p", { class: "why" }, e.why),
    ));
  }
  if (edges.length > max) list.append(el("li", { class: "muted" }, `${edges.length - max} more not shown`));
  if (!edges.length) list.append(el("li", { class: "muted" }, "None found by the current checks"));
  return el("div", {}, el("h3", {}, title), list);
}

function statusTag(e) {
  return e.possible
    ? el("span", { class: "tag maybe" }, "Needs a manual check")
    : el("span", { class: "tag ok" }, "Confirmed");
}

function focusNode(n) {
  if (!n) return;
  select(n);
  S.view.x = S.w / 2 - n.x * S.view.k;
  S.view.y = S.h / 2 - n.y * S.view.k;
  S.dirty = true;
}

// cut, when given, is the step a best fix removes; it is marked in the list.
function setRoute(path, cost, cut) {
  S.route = path;
  S.routeKeys = new Set(path.map((e) => `${e.from}|${e.to}`));
  S.routeNodes = new Set(path.flatMap((e) => [e.from, e.to]));
  S.routeStart = performance.now();
  S.dirty = true;
  const from = S.byId.get(path[0].from), to = S.byId.get(path[path.length - 1].to);
  const steps = el("ol", { class: "steps" });
  for (const e of path) {
    const a = S.byId.get(e.from), b = S.byId.get(e.to);
    const isCut = cut && e.from === cut.from && e.to === cut.to && e.type === cut.type;
    steps.append(el("li", { class: e.possible ? "step possible" : "step" },
      el("p", { class: "step-head" }, el("strong", {}, name(a)), " can get ", el("strong", {}, name(b))),
      el("div", { class: "tags" },
        el("span", { class: "tag" }, e.type), statusTag(e),
        e.technique ? el("span", { class: "tag", title: "MITRE ATT&CK technique" }, e.technique) : null,
        isCut ? el("span", { class: "tag best" }, "Best fix breaks this step") : null),
      el("p", { class: "why" }, e.why),
      e.fix ? el("p", { class: "fix" }, `Fix: ${e.fix}`) : null,
    ));
  }
  const plural = path.length === 1 ? "step" : "steps";
  $("route").replaceChildren(
    el("p", { class: "route-sum" }, `${name(from)} reaches ${name(to)} in ${path.length} ${plural}, cost ${cost}. Lower cost is easier.`),
    steps,
    el("button", { class: "ghost", type: "button", onclick: clearRoute }, "Clear route"),
  );
  fit([...S.routeNodes].map((id) => S.byId.get(id)));
  for (const b of document.querySelectorAll(".reach button")) b.setAttribute("aria-pressed", String(b.dataset.from === path[0].from));
}

function clearRoute() {
  S.route = null;
  S.routeKeys = new Set();
  S.routeNodes = new Set();
  S.dirty = true;
  $("route").replaceChildren();
  for (const b of document.querySelectorAll(".reach button")) b.setAttribute("aria-pressed", "false");
}

function routeMessage(text) {
  clearRoute();
  $("route").replaceChildren(el("p", { class: "route-sum muted" }, text));
}

async function getJSON(url) {
  const res = await fetch(url);
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw Object.assign(new Error(body.error || res.statusText), { status: res.status });
  return body;
}

async function findRoute() {
  const fromText = $("from").value, toText = $("to").value;
  const from = resolve(fromText), to = toText.trim() ? resolve(toText) : null;
  if (!from) return routeMessage(`Nothing called "${fromText}" in this scan. Pick a name from the list.`);
  if (toText.trim() && !to) return routeMessage(`Nothing called "${toText}" in this scan. Pick a name from the list.`);
  const q = new URLSearchParams({ from: from.id });
  if (to) q.set("to", to.id);
  try {
    const r = await getJSON(`api/path?${q}`);
    setRoute(r.path, r.cost);
  } catch (err) {
    if (err.status === 404) routeMessage(`The current checks find no route from ${name(from)} to ${to ? name(to) : "any root account"}.`);
    else routeMessage(`Could not ask rootpath for a route: ${err.message}. Is it still running?`);
  }
}

function routeFrom(n) {
  $("from").value = name(n);
  $("to").value = "";
  findRoute();
}

function fillReach(routes) {
  const list = $("reach");
  list.replaceChildren();
  if (!routes.length) {
    list.append(el("li", { class: "muted" }, "No account reaches root with the current checks."));
    return;
  }
  for (const r of routes) {
    const n = S.byId.get(r.from);
    const plural = r.path.length === 1 ? "step" : "steps";
    list.append(el("li", {}, el("button", {
      type: "button", "data-from": r.from, "aria-pressed": "false",
      onclick: () => { $("from").value = name(n); $("to").value = ""; setRoute(r.path, r.cost); },
    }, el("span", {}, name(n)), el("span", { class: "cost" }, `${r.path.length} ${plural}, cost ${r.cost}`))));
  }
}

// ---------- events ----------

let down = null;

canvas.addEventListener("pointerdown", (ev) => {
  canvas.setPointerCapture(ev.pointerId);
  const n = hit(ev);
  down = { x: ev.clientX, y: ev.clientY, vx: S.view.x, vy: S.view.y, node: n, moved: false, wasPinned: n && n.pinned };
  if (n) n.pinned = true;
  canvas.classList.add("dragging");
});

canvas.addEventListener("pointermove", (ev) => {
  if (!down) {
    const n = hit(ev);
    if (n !== S.hover) { S.hover = n; S.dirty = true; canvas.classList.toggle("over-node", !!n); }
    return;
  }
  const dx = ev.clientX - down.x, dy = ev.clientY - down.y;
  if (Math.abs(dx) + Math.abs(dy) > 3) down.moved = true;
  if (!down.moved) return;
  if (down.node) {
    const p = toWorld(ev);
    down.node.x = p.x;
    down.node.y = p.y;
    reheat(0.2);
  } else {
    S.view.x = down.vx + dx;
    S.view.y = down.vy + dy;
  }
  S.dirty = true;
});

canvas.addEventListener("pointerup", () => {
  if (!down) return;
  if (!down.moved) {
    if (down.node) down.node.pinned = down.wasPinned; // a click does not pin; a drag does
    select(down.node);
  }
  down = null;
  canvas.classList.remove("dragging");
});

canvas.addEventListener("dblclick", (ev) => {
  const n = hit(ev);
  if (n && ACCOUNTS.includes(n.kind) && !n.isRoot) routeFrom(n);
});

canvas.addEventListener("wheel", (ev) => {
  ev.preventDefault();
  const r = canvas.getBoundingClientRect();
  const mx = ev.clientX - r.left, my = ev.clientY - r.top;
  const k = Math.max(0.2, Math.min(4, S.view.k * Math.exp(-ev.deltaY * 0.0015)));
  S.view.x = mx - (mx - S.view.x) * (k / S.view.k);
  S.view.y = my - (my - S.view.y) * (k / S.view.k);
  S.view.k = k;
  S.dirty = true;
}, { passive: false });

$("route-form").addEventListener("submit", (ev) => { ev.preventDefault(); findRoute(); });
$("search").addEventListener("change", () => {
  const n = resolve($("search").value);
  if (n) focusNode(n);
});
$("fit").addEventListener("click", () => fit());
$("show-possible").addEventListener("change", (ev) => { S.showPossible = ev.target.checked; reheat(0.3); });
$("show-everyone").addEventListener("change", (ev) => { S.showEveryone = ev.target.checked; reheat(0.3); });
$("warn-toggle").addEventListener("click", () => {
  const box = $("warnings"), open = box.hidden;
  box.hidden = !open;
  $("warn-toggle").setAttribute("aria-expanded", String(open));
});
document.addEventListener("keydown", (ev) => {
  if (ev.key !== "Escape") return;
  if (!$("warnings").hidden) $("warn-toggle").click();
  else if (S.route) clearRoute();
  else select(null);
});
new ResizeObserver(resize).observe(canvas);
function fillFixes(cuts, routes) {
  const list = $("fixes");
  list.replaceChildren();
  if (!cuts.length) {
    list.append(el("li", { class: "muted" }, routes.length
      ? "None. Every account that reaches root has another route, so no single change cuts it off."
      : "No account reaches root, so there is nothing to fix."));
    return;
  }
  // The cut edge lies on every route of its accounts, so on the first one's cheapest route too.
  const byFrom = new Map(routes.map((r) => [r.from, r]));
  const max = 10;
  for (const c of cuts.slice(0, max)) {
    const r = byFrom.get(c.accounts[0]);
    const who = c.accounts.map((id) => name(S.byId.get(id))).join(", ");
    list.append(el("li", {}, el("button", {
      type: "button", "aria-pressed": "false",
      onclick: (ev) => {
        const b = ev.currentTarget;
        $("from").value = name(S.byId.get(r.from));
        $("to").value = "";
        setRoute(r.path, r.cost, c.edge);
        b.setAttribute("aria-pressed", "true");
      },
    }, el("span", {}, c.edge.fix), el("span", { class: "cost" }, `Cuts off ${c.accounts.length}: ${who}`))));
  }
  if (cuts.length > max) list.append(el("li", { class: "muted" }, `${cuts.length - max} more not shown`));
}

// Draw only when something changed; draw() returns true while a route is still being drawn.
function frame(now) {
  if (S.alpha > 0.01) tick();
  if (S.dirty) S.dirty = draw(now);
  requestAnimationFrame(frame);
}

// ---------- start ----------

async function start() {
  let data, routes, fixes;
  try {
    [data, routes, fixes] = await Promise.all([getJSON("api/graph"), getJSON("api/routes"), getJSON("api/fixes")]);
  } catch (err) {
    $("summary").textContent = `Could not load the scan: ${err.message}. Is rootpath ui still running?`;
    return;
  }
  const hosts = build(data);
  const files = S.nodes.filter((n) => n.kind === "file").length;
  const where = hosts.length === 1 ? hosts[0] : `${hosts.length} hosts (${hosts.join(", ")})`;
  $("summary").textContent = `Scan of ${where}: ${S.nodes.length - files} accounts and groups, ${files} files, ${data.edges.length} steps.`;

  const names = [...S.nodes].map(name).sort((a, b) => a.localeCompare(b));
  $("names").replaceChildren(...names.map((v) => el("option", { value: v })));

  if (data.warnings.length) {
    const t = $("warn-toggle");
    t.hidden = false;
    t.textContent = `${data.warnings.length} scan ${data.warnings.length === 1 ? "warning" : "warnings"}`;
    $("warning-list").replaceChildren(...data.warnings.map((w) => el("li", {}, w)));
  }
  fillReach(routes);
  fillFixes(fixes, routes);

  resize();
  for (let i = 0; i < 400 && S.alpha > 0.01; i++) tick(); // settle before the first paint
  fit();
  requestAnimationFrame(frame);
}

start();
