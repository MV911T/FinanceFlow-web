"use strict";

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

const SVG_NS = "http://www.w3.org/2000/svg";
const DATA_URL = "data.enc.json";
const KEY_STORAGE = "financeflow-key";

const GRID = { width: 680, marginX: 92, top: 95, rowGap: 225 };
const CARD = { w: 124, h: 118, r: 22 };
const CORNER_RADIUS = 18;
const LANE = 14; // offset of L-shaped lines from the card centre line
const PARTICLE_SPEED = 120; // px per second

const COLORS = {
  income: "#f08c1a",
  expense: "#ef5a5a",
  current: "#3b82f6",
  business: "#d49a12",
  investment: "#8b5cf6",
  insurance: "#14b8a6",
  savings: "#20c08f",
  loan: "#64748b",
};

const ICONS = {
  income: "M3 17l6-6 4 4 8-8M14 7h7v7",
  expense: "M6 8h12l-1 12H7L6 8zM9 8a3 3 0 0 1 6 0",
  current: "M3 6h18v12H3zM3 10h18M7 15h4",
  business: "M4 8h16v11H4zM9 8V5h6v3M4 13h16",
  investment: "M4 20V11M10 20V5M16 20v-7M21 20H3",
  insurance: "M12 3l8 3v6c0 5-3.5 8-8 9c-4.5-1-8-4-8-9V6z",
  savings: "M4 5h16v14H4zM12 9a3 3 0 1 0 0 6a3 3 0 0 0 0-6",
  loan: "M3 11l9-7l9 7M5 10v10h14V10M10 20v-6h4v6",
};

const KIND_NAMES = {
  income: "Příjmy",
  expense: "Výdaje",
  current: "Běžný účet",
  business: "Podnikatelský účet",
  investment: "Investice",
  insurance: "Pojistky",
  savings: "Spoření",
  loan: "Úvěr",
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const state = { data: null, particles: [], frame: null };

const numberFmt = new Intl.NumberFormat("cs-CZ", { maximumFractionDigits: 0 });
const preciseFmt = new Intl.NumberFormat("cs-CZ", { maximumFractionDigits: 2 });

function compact(value) {
  const abs = Math.abs(value);
  const sign = value < 0 ? "−" : "";
  if (abs >= 1_000_000) return { value: sign + preciseFmt.format(round(abs / 1e6, 2)), unit: "mil. Kč" };
  if (abs >= 100_000) return { value: sign + preciseFmt.format(round(abs / 1e3, 1)), unit: "tis. Kč" };
  return { value: sign + numberFmt.format(abs), unit: "Kč" };
}

function round(value, digits) {
  const f = 10 ** digits;
  return Math.round(value * f) / f;
}

function money(value) {
  return `${preciseFmt.format(value).replace("-", "−")} Kč`;
}

function czDate(iso) {
  const [y, m, d] = iso.slice(0, 10).split("-").map(Number);
  return `${d}. ${m}. ${y}`;
}

function el(name, attrs = {}, parent = null) {
  const node = document.createElementNS(SVG_NS, name);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  if (parent) parent.appendChild(node);
  return node;
}

function html(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

// ---------------------------------------------------------------------------
// Decryption (AES-GCM, key from PBKDF2-SHA256; see financeflow/crypto.py)
// ---------------------------------------------------------------------------

const b64 = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
const toB64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)));

async function deriveKey(password, envelope) {
  const material = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt: b64(envelope.salt), iterations: envelope.iterations },
    material,
    { name: "AES-GCM", length: 256 },
    true,
    ["decrypt"],
  );
}

async function decrypt(envelope, key) {
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: b64(envelope.iv) }, key, b64(envelope.data),
  );
  return JSON.parse(new TextDecoder().decode(plain));
}

async function loadEnvelope() {
  const response = await fetch(DATA_URL, { cache: "no-store" });
  if (!response.ok) throw new Error("Data se nepodařilo načíst.");
  return response.json();
}

// A remembered key is stored with the salt it was derived for; publishing new
// data uses a new salt, so the password is then asked for again.
async function tryRememberedKey(envelope) {
  const saved = JSON.parse(localStorage.getItem(KEY_STORAGE) || "null");
  if (!saved || saved.salt !== envelope.salt) return null;
  try {
    const key = await crypto.subtle.importKey("raw", b64(saved.key), "AES-GCM", false, ["decrypt"]);
    return await decrypt(envelope, key);
  } catch (_) {
    localStorage.removeItem(KEY_STORAGE);
    return null;
  }
}

// ---------------------------------------------------------------------------
// Layout and routing
// ---------------------------------------------------------------------------

function layoutNodes(nodes) {
  const cols = Math.max(...nodes.map((n) => n.pos[0])) + 1;
  const rows = Math.max(...nodes.map((n) => n.pos[1])) + 1;
  const colGap = cols > 1 ? (GRID.width - 2 * GRID.marginX) / (cols - 1) : 0;
  const placed = nodes.map((n) => ({
    ...n,
    x: cols > 1 ? GRID.marginX + n.pos[0] * colGap : GRID.width / 2,
    y: GRID.top + n.pos[1] * GRID.rowGap,
    labelBelow: n.pos[1] === rows - 1 && rows > 1,
  }));
  const height = GRID.top + (rows - 1) * GRID.rowGap + CARD.h / 2 + 45;
  return { placed, height };
}

function rectOf(n, pad = 0) {
  return {
    x1: n.x - CARD.w / 2 - pad, x2: n.x + CARD.w / 2 + pad,
    y1: n.y - CARD.h / 2 - pad, y2: n.y + CARD.h / 2 + pad,
  };
}

function segmentHitsRect(a, b, r) {
  const minX = Math.min(a.x, b.x), maxX = Math.max(a.x, b.x);
  const minY = Math.min(a.y, b.y), maxY = Math.max(a.y, b.y);
  return maxX > r.x1 && minX < r.x2 && maxY > r.y1 && minY < r.y2;
}

function polylineIsClear(points, obstacles) {
  for (let i = 0; i < points.length - 1; i++) {
    for (const r of obstacles) if (segmentHitsRect(points[i], points[i + 1], r)) return false;
  }
  return true;
}

// Shift an L-shaped route sideways so that several lines leaving one card do
// not run on top of each other.
function shiftL([A, C, B]) {
  const a = { ...A }, c = { ...C }, b = { ...B };
  if (Math.abs(a.y - c.y) < 1) {
    const dy = LANE * Math.sign(B.y - A.y), dx = LANE * Math.sign(A.x - B.x);
    a.y += dy; c.y += dy; c.x += dx; b.x += dx;
  } else {
    const dx = LANE * Math.sign(B.x - A.x), dy = LANE * Math.sign(A.y - B.y);
    a.x += dx; c.x += dx; c.y += dy; b.y += dy;
  }
  return [a, c, b];
}

// Shift a Z-shaped route sideways: its first and last segments are parallel.
function shiftZ([A, C1, C2, B], d) {
  if (Math.abs(A.y - C1.y) < 1) {
    return [{ ...A, y: A.y + d }, { ...C1, y: C1.y + d }, { ...C2, y: C2.y + d }, { ...B, y: B.y + d }];
  }
  return [{ ...A, x: A.x + d }, { ...C1, x: C1.x + d }, { ...C2, x: C2.x + d }, { ...B, x: B.x + d }];
}

function segments(points) {
  return points.slice(1).map((p, i) => [points[i], p]);
}

// Number of stretches where a route would run on top of an earlier line.
function overlaps(points, drawn) {
  let count = 0;
  for (const [a, b] of segments(points)) {
    for (const [c, d] of drawn) {
      const horizontal = Math.abs(a.y - b.y) < 1 && Math.abs(c.y - d.y) < 1 && Math.abs(a.y - c.y) < 3;
      const vertical = Math.abs(a.x - b.x) < 1 && Math.abs(c.x - d.x) < 1 && Math.abs(a.x - c.x) < 3;
      if (horizontal) {
        const lo = Math.max(Math.min(a.x, b.x), Math.min(c.x, d.x));
        const hi = Math.min(Math.max(a.x, b.x), Math.max(c.x, d.x));
        if (hi - lo > 4) count++;
      } else if (vertical) {
        const lo = Math.max(Math.min(a.y, b.y), Math.min(c.y, d.y));
        const hi = Math.min(Math.max(a.y, b.y), Math.max(c.y, d.y));
        if (hi - lo > 4) count++;
      }
    }
  }
  return count;
}

// Find an orthogonal route between two cards that crosses no other card and
// overlaps as few earlier lines (`drawn` segments) as possible: straight,
// L-shaped, Z-shaped through the gap between rows/columns, or a U-shaped detour.
function route(a, b, all, drawn = []) {
  const obstacles = all.filter((n) => n !== a && n !== b).map((n) => rectOf(n, 10));
  const A = { x: a.x, y: a.y }, B = { x: b.x, y: b.y };
  const aligned = Math.abs(a.x - b.x) < 1 || Math.abs(a.y - b.y) < 1;
  const candidates = [];
  if (aligned) candidates.push([A, B]);
  else {
    const l1 = [A, { x: b.x, y: a.y }, B], l2 = [A, { x: a.x, y: b.y }, B];
    candidates.push(shiftL(l1), shiftL(l2), l1, l2);
    const xm = (a.x + b.x) / 2, ym = (a.y + b.y) / 2;
    for (const z of [[A, { x: xm, y: a.y }, { x: xm, y: b.y }, B], [A, { x: a.x, y: ym }, { x: b.x, y: ym }, B]]) {
      candidates.push(z, shiftZ(z, LANE), shiftZ(z, -LANE));
    }
  }
  const dy = CARD.h / 2 + 45, dx = CARD.w / 2 + 45;
  if (Math.abs(a.y - b.y) < 1) {
    for (const d of [dy, -dy]) candidates.push([A, { x: a.x, y: a.y + d }, { x: b.x, y: b.y + d }, B]);
  } else if (Math.abs(a.x - b.x) < 1) {
    for (const d of [dx, -dx]) candidates.push([A, { x: a.x + d, y: a.y }, { x: b.x + d, y: b.y }, B]);
  }
  const clear = candidates.filter((p) => polylineIsClear(p, obstacles));
  let chosen = clear[0] || candidates[0];
  let best = overlaps(chosen, drawn);
  for (const p of clear) {
    const score = overlaps(p, drawn);
    if (score < best) [chosen, best] = [p, score];
  }
  const points = clipToCards(chosen, a, b);
  drawn.push(...segments(points));
  return points;
}

function clipToCards(points, a, b) {
  const pts = points.map((p) => ({ ...p }));
  const clip = (p, next, n) => {
    if (Math.abs(p.x - next.x) < 1) p.y = n.y + Math.sign(next.y - p.y) * CARD.h / 2;
    else p.x = n.x + Math.sign(next.x - p.x) * CARD.w / 2;
  };
  clip(pts[0], pts[1], a);
  clip(pts[pts.length - 1], pts[pts.length - 2], b);
  return pts;
}

function pathData(points) {
  let d = `M${points[0].x},${points[0].y}`;
  for (let i = 1; i < points.length - 1; i++) {
    const prev = points[i - 1], cur = points[i], next = points[i + 1];
    const r = Math.min(
      CORNER_RADIUS,
      Math.hypot(cur.x - prev.x, cur.y - prev.y) / 2,
      Math.hypot(next.x - cur.x, next.y - cur.y) / 2,
    );
    const inX = cur.x - Math.sign(cur.x - prev.x) * r;
    const inY = cur.y - Math.sign(cur.y - prev.y) * r;
    const outX = cur.x + Math.sign(next.x - cur.x) * r;
    const outY = cur.y + Math.sign(next.y - cur.y) * r;
    d += ` L${inX},${inY} Q${cur.x},${cur.y} ${outX},${outY}`;
  }
  const last = points[points.length - 1];
  return `${d} L${last.x},${last.y}`;
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

function bankName(id) {
  return state.data.banks.find((b) => b.id === id)?.name ?? "";
}

function renderFlow() {
  const svg = document.getElementById("flow");
  svg.replaceChildren();
  state.particles = [];
  const { nodes, links } = state.data;
  const { placed, height } = layoutNodes(nodes);
  svg.setAttribute("viewBox", `0 0 ${GRID.width} ${height}`);
  const byId = Object.fromEntries(placed.map((n) => [n.id, n]));

  const defs = el("defs", {}, svg);
  const shadow = el("filter", { id: "shadow", x: "-30%", y: "-30%", width: "160%", height: "160%" }, defs);
  el("feDropShadow", { dx: 0, dy: 4, stdDeviation: 8, "flood-color": "#1b2430", "flood-opacity": 0.08 }, shadow);
  const glow = el("filter", { id: "glow", x: "-100%", y: "-100%", width: "300%", height: "300%" }, defs);
  el("feGaussianBlur", { stdDeviation: 2.5 }, glow);

  const lineLayer = el("g", {}, svg);
  const particleLayer = el("g", {}, svg);
  const nodeLayer = el("g", {}, svg);

  const drawn = []; // segments already routed, to keep lines apart
  const maxAmount = Math.max(1, ...links.map((l) => l.amount));
  for (const link of links) {
    const source = byId[link.source], target = byId[link.target];
    if (!source || !target) continue;
    const share = link.amount / maxAmount;
    const color = COLORS[source.kind === "current" ? target.kind : source.kind];
    const path = el("path", {
      d: pathData(route(source, target, placed, drawn)),
      class: "active-line",
      stroke: color,
      "stroke-width": (1.6 + share * 2.4).toFixed(2),
    }, lineLayer);
    el("title", {}, path).textContent = `${source.name} → ${target.name}: ${money(link.amount)}`;

    const length = path.getTotalLength();
    const count = Math.max(1, Math.round(1 + share * 3));
    for (let i = 0; i < count; i++) {
      const group = el("g", {}, particleLayer);
      el("ellipse", { rx: 6, ry: 9, fill: color, opacity: 0.35, filter: "url(#glow)" }, group);
      el("ellipse", { rx: 3, ry: 5.5, fill: color }, group);
      state.particles.push({ path, length, group, offset: (i / count) * length });
    }
  }

  // Grey connectors from every node to the main account show the structure
  // even before any money has moved.
  const hub = placed.find((n) => n.kind === "current");
  const pairKey = (x, y) => [x, y].sort().join("|");
  const activePairs = new Set(links.map((l) => pairKey(l.source, l.target)));
  if (hub) {
    for (const n of placed) {
      if (n === hub || activePairs.has(pairKey(n.id, hub.id))) continue;
      el("path", { d: pathData(route(n, hub, placed, drawn)), class: "idle-line" }, lineLayer);
    }
  }

  for (const n of placed) drawNode(nodeLayer, n);

  // Detours may run below the last row of cards: make room for them.
  const lowest = Math.max(height, ...drawn.flat().map((p) => p.y + 16));
  svg.setAttribute("viewBox", `0 0 ${GRID.width} ${lowest}`);

  const monthly = state.data.basis === "regular";
  const missing = monthly
    ? state.data.regular.filter((r) => r.amount === null && r.frequency !== "yearly").length
    : 0;
  // Money entering and leaving the system; transfers between own accounts
  // are not counted.
  const income = nodes.filter((n) => n.kind === "income").reduce((sum, n) => sum + n.outflow, 0);
  const spent = nodes.filter((n) => n.kind === "expense").reduce((sum, n) => sum + n.inflow, 0);
  const summary = `Příjmy ${money(income)}, výdaje ${money(spent)}, rozdíl ${money(income - spent)}`;
  document.getElementById("hint").textContent = links.length
    ? `${summary}${monthly ? " měsíčně" : ""}.` +
      (missing ? ` U ${missing} ${missing === 1 ? "platby" : "plateb"} chybí částka.` : "")
    : "Zatím tu nejsou žádné pohyby. Doplníme je z výpisů a tvé evidence.";
  startAnimation();
}

function drawNode(layer, n) {
  const g = el("g", { transform: `translate(${n.x},${n.y})` }, layer);
  const color = COLORS[n.kind];
  const busy = n.inflow > 0 || n.outflow > 0;
  el("rect", {
    x: -CARD.w / 2, y: -CARD.h / 2, width: CARD.w, height: CARD.h, rx: CARD.r,
    fill: "#fff", stroke: color, "stroke-opacity": busy ? 0.5 : 0.2,
    "stroke-width": busy ? 3 : 2, filter: "url(#shadow)",
  }, g);
  el("path", { d: ICONS[n.kind], class: "node-icon", transform: "translate(-12,-49)" }, g);

  // Accounts show their balance, income/expense nodes the amount that moved.
  const isOuter = n.kind === "income" || n.kind === "expense";
  const shown = isOuter ? (n.kind === "income" ? n.outflow : n.inflow) : n.balance;
  const hasValue = shown !== null && (!isOuter || shown > 0);
  const { value, unit } = hasValue ? compact(shown) : { value: "—", unit: "" };
  const perMonth = isOuter && hasValue && state.data.basis === "regular";
  const valueText = el("text", { y: 10, class: "node-value" }, g);
  valueText.textContent = value;
  if (value.length > 7) valueText.setAttribute("font-size", 22);
  el("text", { y: 30, class: "node-unit" }, g).textContent = perMonth ? `${unit} / měs.` : unit;
  if (n.bank) el("text", { y: 49, class: "node-sub" }, g).textContent = bankName(n.bank);

  const labelY = n.labelBelow ? CARD.h / 2 + 28 : -CARD.h / 2 - 16;
  const label = el("text", {
    y: labelY, class: "node-label",
    stroke: "#eef2f6", "stroke-width": 6, "paint-order": "stroke",
  }, g);
  label.textContent = n.name;
}

function startAnimation() {
  cancelAnimationFrame(state.frame);
  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  let last = performance.now();
  const tick = (now) => {
    const dt = Math.min(0.05, (now - last) / 1000);
    last = now;
    for (const p of state.particles) {
      if (!reduceMotion) p.offset = (p.offset + PARTICLE_SPEED * dt) % p.length;
      const pos = p.path.getPointAtLength(p.offset);
      const ahead = p.path.getPointAtLength(Math.min(p.length, p.offset + 1));
      const angle = (Math.atan2(ahead.y - pos.y, ahead.x - pos.x) * 180) / Math.PI - 90;
      const edge = Math.min(p.offset, p.length - p.offset);
      p.group.setAttribute("opacity", Math.min(1, edge / 18).toFixed(2));
      p.group.setAttribute("transform", `translate(${pos.x},${pos.y}) rotate(${angle})`);
    }
    if (state.particles.length && !reduceMotion) state.frame = requestAnimationFrame(tick);
  };
  state.frame = requestAnimationFrame(tick);
}

function renderBanks() {
  const { nodes, banks, excluded } = state.data;
  const container = document.getElementById("banks");
  container.replaceChildren();
  const groups = [
    ...banks.map((b) => ({ title: b.name, id: b.id })),
    { title: "Mimo banky", id: null },
  ];
  for (const group of groups) {
    const members = nodes.filter((n) => (n.bank ?? null) === group.id);
    const skipped = (excluded || []).filter((x) => (x.bank ?? null) === group.id);
    if (!members.length && !skipped.length) continue;
    const section = html("div", "bank");
    section.appendChild(html("h3", "", group.title));
    const list = html("ul", "list");
    for (const n of members) {
      const li = html("li");
      const dot = html("span", "dot");
      dot.style.background = COLORS[n.kind];
      const text = html("span", "grow");
      text.append(html("span", "", n.name), html("br"), html("span", "muted", KIND_NAMES[n.kind]));
      const isOuter = n.kind === "income" || n.kind === "expense";
      const amount = isOuter
        ? (n.inflow || n.outflow ? money(n.kind === "income" ? n.outflow : n.inflow) : "")
        : (n.balance === null ? "zůstatek zatím neznám" : money(n.balance));
      li.append(dot, text, html("span", n.balance === null && !isOuter ? "muted" : "amount", amount));
      list.appendChild(li);
    }
    for (const x of skipped) {
      const li = html("li", "excluded");
      const dot = html("span", "dot");
      dot.style.background = "#cfd5dd";
      const text = html("span", "grow");
      text.append(html("span", "", x.name), html("br"), html("span", "muted", "Nesledujeme"));
      li.append(dot, text);
      list.appendChild(li);
    }
    section.appendChild(list);
    container.appendChild(section);
  }
}

function paymentItem(m, byId) {
  const from = byId[m.source], to = byId[m.target];
  const route = `${from?.name ?? m.source} → ${to?.name ?? m.target}`;
  const li = html("li");
  const dot = html("span", "dot");
  dot.style.background = COLORS[to?.kind === "expense" ? from?.kind : to?.kind] || "#999";
  const text = html("span", "grow");
  const details = [
    m.payee ? route : null,
    m.day ? czDate(m.day) : null,
    m.due ? `splatnost ${m.due}` : null,
    m.payee_account ? `účet ${m.payee_account}` : null,
    m.variable_symbol ? `VS ${m.variable_symbol}` : null,
    m.note,
  ];
  text.append(
    html("span", "", m.payee || route),
    html("br"),
    html("span", "muted", details.filter(Boolean).join(" · ")),
  );
  const amount = m.amount === null
    ? html("span", "muted", "částka chybí")
    : html("span", "amount", money(m.amount));
  li.append(dot, text, amount);
  return li;
}

// Payments grouped by the account they leave from, in diagram order.
function groupedPayments(items, byId, nodes) {
  const container = document.createDocumentFragment();
  for (const node of nodes) {
    const group = items.filter((m) => m.source === node.id);
    if (!group.length) continue;
    const section = html("div", "bank");
    const known = group.filter((m) => m.amount !== null).reduce((sum, m) => sum + m.amount, 0);
    const title = html("h3", "group-title");
    title.append(
      html("span", "", node.bank ? `${node.name} · ${bankName(node.bank)}` : node.name),
      html("span", "", money(known)),
    );
    section.appendChild(title);
    const list = html("ul", "list");
    for (const m of group) list.appendChild(paymentItem(m, byId));
    section.appendChild(list);
    container.appendChild(section);
  }
  return container;
}

function renderMovements() {
  const { nodes, basis } = state.data;
  const byId = Object.fromEntries(nodes.map((n) => [n.id, n]));
  const container = document.getElementById("movements");
  container.replaceChildren();
  const regular = state.data.regular || [];
  const yearly = regular.filter((r) => r.frequency === "yearly");
  const yearlyPanel = document.getElementById("yearly-panel");
  yearlyPanel.hidden = !yearly.length;
  document.getElementById("yearly").replaceChildren(groupedPayments(yearly, byId, nodes));

  if (basis === "movements") {
    document.querySelector("#movements-panel h2").textContent = "Pohyby";
    const list = html("ul", "list");
    for (const m of state.data.movements) list.appendChild(paymentItem(m, byId));
    container.appendChild(list);
    return;
  }
  document.querySelector("#movements-panel h2").textContent = "Pravidelné měsíční platby";
  const monthly = regular.filter((r) => r.frequency !== "yearly");
  if (!monthly.length) {
    container.appendChild(html("p", "empty", "Zatím žádné platby."));
    return;
  }
  container.appendChild(groupedPayments(monthly, byId, nodes));
}

function showDashboard(data) {
  state.data = data;
  document.getElementById("login").hidden = true;
  document.getElementById("app").hidden = false;
  const period = document.getElementById("period");
  period.textContent = data.basis === "movements"
    ? `${czDate(data.period.from)} – ${czDate(data.period.to)}`
    : data.basis === "regular" ? "Pravidelné měsíční platby" : "Struktura účtů";
  document.getElementById("generated").textContent = `Data připravena ${czDate(data.generated)}`;
  renderFlow();
  renderBanks();
  renderMovements();
}

function showLogin(message = "") {
  cancelAnimationFrame(state.frame);
  state.data = null;
  document.getElementById("app").hidden = true;
  document.getElementById("login").hidden = false;
  document.getElementById("login-error").textContent = message;
  document.querySelector("#login-form input[name=password]").focus();
}

// ---------------------------------------------------------------------------
// Start
// ---------------------------------------------------------------------------

let envelopePromise = loadEnvelope();

document.getElementById("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.target;
  const error = document.getElementById("login-error");
  const button = form.querySelector("button");
  error.textContent = "";
  button.disabled = true;
  button.textContent = "Odemykám…";
  try {
    const envelope = await envelopePromise;
    const key = await deriveKey(form.elements.password.value, envelope);
    let data;
    try {
      data = await decrypt(envelope, key);
    } catch (_) {
      throw new Error("Špatné heslo.");
    }
    if (form.elements.remember.checked) {
      const raw = await crypto.subtle.exportKey("raw", key);
      localStorage.setItem(KEY_STORAGE, JSON.stringify({ salt: envelope.salt, key: toB64(raw) }));
    }
    form.reset();
    showDashboard(data);
  } catch (e) {
    envelopePromise = loadEnvelope();
    error.textContent = e.message;
  } finally {
    button.disabled = false;
    button.textContent = "Otevřít";
  }
});

document.getElementById("logout").addEventListener("click", () => {
  localStorage.removeItem(KEY_STORAGE);
  showLogin();
});

(async () => {
  try {
    const data = await tryRememberedKey(await envelopePromise);
    if (data) showDashboard(data);
  } catch (e) {
    document.getElementById("login-error").textContent = e.message;
  }
})();
