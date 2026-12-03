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

// Logos are data: URLs from the decrypted payload; accept nothing else.
function bankIcon(id) {
  const icon = state.data.banks.find((b) => b.id === id)?.icon;
  return typeof icon === "string" && icon.startsWith("data:image/") ? icon : null;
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
    ? state.data.regular.filter((r) => r.amount === null && r.frequency !== "yearly" && !r.paused).length
    : 0;
  // Money entering and leaving the system; transfers between own accounts
  // are not counted.
  const income = nodes.filter((n) => n.kind === "income").reduce((sum, n) => sum + n.outflow, 0);
  const spent = nodes.filter((n) => n.kind === "expense").reduce((sum, n) => sum + n.inflow, 0);
  const summary = monthly
    ? "Účty ukazují měsíční bilanci včetně ročních plateb rozpočítaných na měsíc."
    : `Příjmy ${money(income)}, výdaje ${money(spent)}, rozdíl ${money(income - spent)}.`;
  document.getElementById("hint").textContent = links.length
    ? summary +
      (missing ? ` U ${missing} ${missing === 1 ? "platby" : "plateb"} chybí částka.` : "")
    : "Zatím tu nejsou žádné pohyby. Doplníme je z výpisů a tvé evidence.";
  startAnimation();
}

function drawNode(layer, n) {
  const g = el("g", { transform: `translate(${n.x},${n.y})`, class: "node", tabindex: 0, role: "button",
    "aria-label": `${n.name} – podrobnosti` }, layer);
  g.addEventListener("click", () => openNode(n));
  g.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") { event.preventDefault(); openNode(n); }
  });
  const color = COLORS[n.kind];
  const busy = n.inflow > 0 || n.outflow > 0;
  el("rect", {
    x: -CARD.w / 2, y: -CARD.h / 2, width: CARD.w, height: CARD.h, rx: CARD.r,
    fill: "#fff", stroke: color, "stroke-opacity": busy ? 0.5 : 0.2,
    "stroke-width": busy ? 3 : 2, filter: "url(#shadow)",
  }, g);
  const logo = bankIcon(n.bank);
  if (logo) {
    // Wide logos (word marks) get more room than square ones.
    el("image", { href: logo, x: -40, y: -53, width: 80, height: 32, preserveAspectRatio: "xMidYMid meet" }, g);
  } else {
    el("path", { d: ICONS[n.kind], class: "node-icon", transform: "translate(-12,-49)" }, g);
  }

  // Accounts show their monthly balance (in − out, yearly payments as 1/12),
  // income/expense nodes the amount that moves each month.
  const isOuter = n.kind === "income" || n.kind === "expense";
  const busyAccount = !isOuter && (n.inflow > 0 || n.outflow > 0);
  const shown = isOuter ? (n.kind === "income" ? n.outflow : n.inflow) : busyAccount ? Math.round(n.inflow - n.outflow + yearlyPerMonth(n.id)) : null;
  const hasValue = shown !== null && (!isOuter || shown > 0);
  const formatted = hasValue ? compact(shown) : { value: "—", unit: "" };
  const { unit } = formatted;
  const value = !isOuter && hasValue && shown > 0 ? `+${formatted.value}` : formatted.value;
  const perMonth = hasValue && state.data.basis === "regular";
  const valueText = el("text", { y: 10, class: "node-value" }, g);
  valueText.textContent = value;
  if (!isOuter && hasValue) valueText.style.fill = shown >= 0 ? "#148a5c" : "#e04848";
  if (value.length > 7) valueText.setAttribute("font-size", 22);
  // Accounts show a balance, income and expenses a monthly flow: say which.
  el("text", { y: 30, class: "node-unit" }, g).textContent = perMonth ? `${unit} / měs.` : unit;
  if (n.bank && !logo) el("text", { y: 49, class: "node-sub" }, g).textContent = bankName(n.bank);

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
  const byId = Object.fromEntries(nodes.map((n) => [n.id, n]));
  const regular = state.data.regular || [];
  const container = document.getElementById("banks");
  container.replaceChildren();
  const groups = [...banks.map((b) => ({ title: b.name, id: b.id })), { title: "Mimo banky", id: null }];
  for (const group of groups) {
    const members = nodes.filter((n) => (n.bank ?? null) === group.id);
    const skipped = (excluded || []).filter((x) => (x.bank ?? null) === group.id);
    if (!members.length && !skipped.length) continue;
    const section = html("div", "bank");
    const heading = html("h3", "bank-title");
    const logo = bankIcon(group.id);
    if (logo) {
      const img = html("img", "bank-logo");
      img.src = logo;
      img.alt = "";
      heading.appendChild(img);
    }
    heading.appendChild(html("span", "", group.title));
    section.appendChild(heading);
    for (const n of members) section.appendChild(accountDetails(n, regular, byId));
    for (const x of skipped) {
      const row = html("div", "account-row excluded");
      const dot = html("span", "dot");
      dot.style.background = "#cfd5dd";
      const text = html("span", "grow");
      text.append(html("span", "", x.name), html("br"), html("span", "muted", "Nesledujeme"));
      row.append(dot, text);
      section.appendChild(row);
    }
    container.appendChild(section);
  }
}

// Yearly payments of an account spread over the months (in − out, per month),
// so an account's balance shows what is really left each month.
function yearlyPerMonth(id) {
  return (state.data.regular || [])
    .filter((r) => !r.paused && r.frequency === "yearly" && r.amount !== null)
    .reduce((t, r) => t + (r.target === id ? r.amount : 0) - (r.source === id ? r.amount : 0), 0) / 12;
}

// One account: a summary row that opens the list of its payments.
function accountDetails(n, regular, byId) {
  const active = regular.filter((r) => !r.paused);
  const paused = regular.filter((r) => r.paused && (r.source === n.id || r.target === n.id));
  const monthly = active.filter((r) => r.frequency !== "yearly");
  const statement = (state.data.statements || {})[n.id];
  const outgoing = monthly.filter((r) => r.source === n.id);
  const incoming = monthly.filter((r) => r.target === n.id);
  const yearly = active.filter((r) => r.frequency === "yearly" && (r.source === n.id || r.target === n.id));
  const sum = (list) => list.reduce((total, r) => total + (r.amount ?? 0), 0);

  const details = html("details", "account");
  const summary = html("summary", "account-row");
  const dot = html("span", "dot");
  dot.style.background = COLORS[n.kind];
  const text = html("span", "grow");
  const flows = [];
  if (incoming.length) flows.push(`+${money(sum(incoming))}`);
  if (outgoing.length) flows.push(`−${money(sum(outgoing))}`);
  text.append(
    html("span", "", n.name),
    html("br"),
    html("span", "muted", [KIND_NAMES[n.kind], flows.length ? `${flows.join(" / ")} měsíčně` : null,
      statement ? `výpisy do ${czDate(statement.to)}` : null]
      .filter(Boolean).join(" · ")),
  );
  const isOuter = n.kind === "income" || n.kind === "expense";
  const net = Math.round(sum(incoming) - sum(outgoing) + yearlyPerMonth(n.id));
  const amount = isOuter
    ? html("span", "amount", sum(n.kind === "income" ? outgoing : incoming) ? money(sum(n.kind === "income" ? outgoing : incoming)) : "")
    : !(incoming.length || outgoing.length)
      ? html("span", "muted", "")
      : html("span", `amount ${net >= 0 ? "pos" : "neg"}`, `${net >= 0 ? "+" : "−"}${money(Math.abs(net))} / měs.`);
  const { body, count } = accountBody(n, regular, byId);
  const chevron = html("span", "chevron");
  if (!count) chevron.style.visibility = "hidden";
  summary.append(dot, text, amount, chevron);
  details.append(summary, body);
  if (!count) {
    details.classList.add("empty-account");
    summary.addEventListener("click", (event) => event.preventDefault());
  }
  return details;
}

// The payments of one account, grouped; shared by the list and the pop-up.
function accountBody(n, regular, byId) {
  const active = regular.filter((r) => !r.paused);
  const paused = regular.filter((r) => r.paused && (r.source === n.id || r.target === n.id));
  const monthly = active.filter((r) => r.frequency !== "yearly");
  const statement = (state.data.statements || {})[n.id];
  const outgoing = monthly.filter((r) => r.source === n.id);
  const incoming = monthly.filter((r) => r.target === n.id);
  const yearly = active.filter((r) => r.frequency === "yearly" && (r.source === n.id || r.target === n.id));
  const sum = (list) => list.reduce((total, r) => total + (r.amount ?? 0), 0);
  // Only regular payments are shown; one-off statement transactions are
  // worked through offline (labels.csv) and stay off the page.
  const count = outgoing.length + incoming.length + yearly.length + paused.length;
  const titles = {
    income: ["", "Měsíční příjmy"],
    expense: ["Měsíční výdaje", ""],
  }[n.kind] || ["Příchozí měsíčně", "Odchozí měsíčně"];

  const body = html("div", "account-body");
  const block = (title, items) => {
    if (!items.length) return;
    const head = html("h4", "group-title");
    const known = items.some((m) => m.amount !== null);
    head.append(html("span", "", title));
    const sorted = [...items].sort((a, b) => (b.amount ?? 0) - (a.amount ?? 0));
    body.append(head, paymentTable(sorted, n, byId, known ? sum(items) : null));
  };
  const isOuter = n.kind === "income" || n.kind === "expense";
  if (!isOuter && count) {
    // What regularly comes in and goes out each month, and what is left.
    const inSum = sum(incoming), outSum = sum(outgoing), yearSum = sum(yearly.filter((r) => r.source === n.id));
    const balance = Math.round(inSum - outSum + yearlyPerMonth(n.id));
    const strip = html("div", "balance-strip");
    const tile = (label, value, cls) => {
      const t = html("div", `balance-tile ${cls || ""}`);
      t.append(html("span", "balance-label", label), html("span", "balance-value", value));
      strip.appendChild(t);
    };
    tile("Přichází měsíčně", `+${money(inSum)}`, "in");
    tile("Odchází měsíčně", `−${money(outSum)}`, "out");
    if (yearSum) tile("Roční platby / měs.", `−${money(Math.round(yearSum / 12))}`, "out");
    tile("Bilance měsíčně", `${balance >= 0 ? "+" : "−"}${money(Math.abs(balance))}`, balance >= 0 ? "in" : "out");
    body.appendChild(strip);
    if (yearSum) {
      body.appendChild(html("p", "statement-note",
        `Roční platby ${money(yearSum)} / rok jsou v bilanci rozpočítané na měsíc; mezi nimi se na ně spoří.`));
    }
  }
  if (statement) {
    body.appendChild(html("p", "statement-note",
      `Ověřeno výpisy ${czDate(statement.from)} – ${czDate(statement.to)} (zůstatek ${money(statement.closing)}).`));
  }
  block(titles[0], incoming);
  block(titles[1], outgoing);
  block("Roční platby", yearly);
  block("Pozastavené", paused);
  if (!count) body.appendChild(html("p", "empty", "Zatím žádné platby."));
  return { body, count };
}

// Pop-up with what a tile in the diagram is made of.
function openNode(n) {
  const byId = Object.fromEntries(state.data.nodes.map((x) => [x.id, x]));
  const regular = state.data.regular || [];
  const dialog = document.getElementById("node-dialog");
  const titles = { income: "Z čeho se skládají příjmy", expense: "Z čeho se skládají výdaje" };
  document.getElementById("node-dialog-title").textContent = titles[n.kind] || n.name;

  const summary = document.getElementById("node-dialog-summary");
  summary.replaceChildren();
  const isOuter = n.kind === "income" || n.kind === "expense";
  if (isOuter) {
    // Monthly total and how it splits between the accounts.
    const own = regular.filter((r) => !r.paused && r.frequency !== "yearly" && r.amount !== null
      && (n.kind === "income" ? r.source === n.id : r.target === n.id));
    const split = {};
    for (const r of own) {
      const other = n.kind === "income" ? r.target : r.source;
      split[other] = (split[other] || 0) + r.amount;
    }
    const total = own.reduce((t, r) => t + r.amount, 0);
    summary.append(html("p", "dialog-total", `${money(total)} měsíčně`));
    const parts = Object.entries(split).sort((a, b) => b[1] - a[1]).map(([id, value]) =>
      `${n.kind === "income" ? "na" : "z"} ${byId[id]?.name ?? "neznámý účet"} ${money(value)}`);
    if (parts.length) summary.append(html("p", "muted-note", parts.join(" · ")));
  } else {
    summary.append(html("p", "muted-note", [KIND_NAMES[n.kind], bankName(n.bank),
      n.balance === null ? "zůstatek ?" : `zůstatek ${money(n.balance)}`].filter(Boolean).join(" · ")));
  }
  const body = isOuter ? outerTable(n, regular, byId) : accountBody(n, regular, byId).body;
  document.getElementById("node-dialog-body").replaceChildren(body);
  dialog.showModal();
}

// Income or expenses as one compact table, grouped by account, largest first.
function outerTable(n, regular, byId) {
  const mine = regular.filter((r) => !r.paused && (n.kind === "income" ? r.source === n.id : r.target === n.id));
  const otherOf = (r) => (n.kind === "income" ? r.target : r.source);
  const shortCheck = (m) => {
    const c = m.check;
    if (!c) return html("span", "cell-sub", "—");
    const texts = { ok: "✓", differs: "≠", partial: `△ ${c.months_found}/${c.months_total}`, missing: "✕" };
    const neutral = m.frequency === "yearly" && c.status === "missing";
    return html("span", `badge-check ${c.status}${neutral ? " neutral" : ""}`,
      neutral ? "zatím ne" : texts[c.status]);
  };
  const amountText = (m) => (m.amount === null ? "chybí" : `${m.approximate ? "≈ " : ""}${money(m.amount)}`);
  const wrap = html("div");
  const section = (title, items, suffix) => {
    if (!items.length) return;
    const groups = {};
    for (const r of items) (groups[otherOf(r) ?? "?"] ||= []).push(r);
    const total = (list) => list.reduce((t, r) => t + (r.amount ?? 0), 0);
    const rows = [];
    for (const [id, list] of Object.entries(groups).sort((a, b) => total(b[1]) - total(a[1]))) {
      const head = html("tr", "group-row");
      head.append(html("td", "", `${n.kind === "income" ? "Na účet" : "Z účtu"}: ${byId[id]?.name ?? "neznámý"}`),
        html("td"), html("td", "num", money(total(list))));
      rows.push(head);
      for (const m of [...list].sort((a, b) => (b.amount ?? 0) - (a.amount ?? 0))) {
        const tr = html("tr");
        const name = cell("", html("span", "cell-main", m.payee || "?"),
          m.due ? html("span", "cell-sub", ` · ${m.due}`) : null);
        tr.append(name, cell("", shortCheck(m)), cell("num", amountText(m)));
        rows.push(tr);
      }
    }
    const head = html("h4", "group-title");
    head.append(html("span", "", title), html("span", "", `${money(total(items))}${suffix}`));
    wrap.append(head, table([["Platba"], ["Výpisy"], ["Částka", "num"]], rows, ["64%", "14%", "22%"]));
  };
  section(n.kind === "income" ? "Měsíční příjmy" : "Měsíční výdaje",
    mine.filter((r) => r.frequency !== "yearly"), " / měs.");
  section("Roční platby", mine.filter((r) => r.frequency === "yearly"), " / rok");
  return wrap;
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
  const badge = m.paused ? html("span", "badge-check neutral", "⏸ pozastaveno") : checkBadge(m);
  if (m.paused) li.classList.add("paused");
  if (badge) text.append(html("br"), badge);
  li.append(dot, text, amount);
  return li;
}

function table(headers, rows, widths) {
  const wrap = html("div", "table-wrap");
  const t = html("table", "pay-table");
  // Fixed column widths keep the tables of one account aligned.
  const cols = t.appendChild(html("colgroup"));
  for (const w of widths) { const c = html("col"); c.style.width = w; cols.appendChild(c); }
  const head = html("tr");
  for (const [label, cls] of headers) head.appendChild(html("th", cls || "", label));
  t.appendChild(html("thead")).appendChild(head);
  const tbody = t.appendChild(html("tbody"));
  for (const row of rows) tbody.appendChild(row);
  wrap.appendChild(t);
  return wrap;
}

function cell(cls, ...children) {
  const td = html("td", cls);
  for (const c of children.filter(Boolean)) td.append(typeof c === "string" ? c : c);
  return td;
}

// Regular payments of an account as a table.
function paymentTable(items, n, byId, total = null) {
  const rows = items.map((m) => {
    const tr = html("tr");
    if (m.paused) tr.classList.add("paused");
    const other = m.source === n.id ? m.target : m.source;
    const otherName = byId[other]?.name ?? (other ? other : "?");
    const direction = m.source === n.id ? `→ ${otherName}` : `← ${otherName}`;
    const sub = [direction, m.due ? `splatnost ${m.due}` : null].filter(Boolean).join(" · ");
    const name = cell("", html("div", "cell-main", m.payee || otherName), html("div", "cell-sub", sub),
      m.note ? html("div", "cell-note", m.note) : null);
    const [prefix, rest] = (m.payee_account || "").split(":");
    const special = { card: `kartou · ${rest}`, loan: `úvěr č. ${rest}` }[rest !== undefined ? prefix : ""];
    const account = cell("", m.payee_account
      ? html("div", special ? "" : "mono", special || m.payee_account)
      : html("div", "cell-sub", "—"),
      m.variable_symbol ? html("div", "cell-sub", `VS ${m.variable_symbol}`) : null);
    const badge = m.paused ? html("span", "badge-check neutral", "⏸ pozastaveno") : checkBadge(m);
    const check = cell("", badge || html("span", "cell-sub", "—"));
    const amount = cell("num", m.amount === null ? html("span", "cell-sub", "chybí")
      : `${m.approximate ? "≈ " : ""}${money(m.amount)}`);
    tr.append(name, account, check, amount);
    return tr;
  });
  const t = table([["Platba"], ["Účet / VS"], ["Výpisy"], ["Částka", "num"]], rows, ["42%", "22%", "22%", "14%"]);
  if (total !== null) {
    const foot = html("tr", "total-row");
    foot.append(html("td", "", "Celkem"), html("td"), html("td"), html("td", "num", money(total)));
    t.querySelector("table").appendChild(html("tfoot")).appendChild(foot);
  }
  return t;
}

// How a regular payment compares with the account's statements.
function checkBadge(m) {
  const c = m.check;
  if (!c) return null;
  const amounts = c.amounts.map((a) => money(a)).join(", ");
  const texts = {
    ok: m.frequency === "yearly"
      ? `✓ ve výpisu ${c.last_seen ? czDate(c.last_seen) : ""}`
      : `✓ ${c.months_found}/${c.months_total} měs.`,
    differs: c.group_total !== null && c.group_total !== undefined
      ? `≠ části úvěru ${money(c.group_total)}, splátka ${money(c.amounts[c.amounts.length - 1])}`
      : `≠ ve výpisech ${amounts}`,
    partial: `△ ${c.months_found}/${c.months_total} měs.`,
    missing: m.frequency === "yearly" ? "ve výpisech zatím není" : "✕ ve výpisech není",
  };
  return html("span", `badge-check ${c.status}${m.frequency === "yearly" && c.status === "missing" ? " neutral" : ""}`, texts[c.status]);
}

// The overall monthly balance of regular income and expenses, at the top.
function renderSummary() {
  const box = document.getElementById("summary");
  const nodes = state.data.nodes;
  const income = nodes.filter((n) => n.kind === "income").reduce((t, n) => t + n.outflow, 0);
  const expenses = nodes.filter((n) => n.kind === "expense").reduce((t, n) => t + n.inflow, 0);
  box.hidden = state.data.basis !== "regular" || !(income || expenses);
  if (box.hidden) return;
  const yearlyOut = (state.data.regular || [])
    .filter((r) => !r.paused && r.frequency === "yearly" && r.amount !== null
      && nodes.find((n) => n.id === r.target)?.kind === "expense")
    .reduce((t, r) => t + r.amount, 0);
  const balance = income - expenses;
  const withYearly = balance - yearlyOut / 12;
  const signed = (v) => `${v >= 0 ? "+" : "−"}${money(Math.round(Math.abs(v)))}`;
  const main = html("div", "summary-main");
  main.append(
    html("span", "summary-label", "Měsíční bilance pravidelných plateb (vč. ročních)"),
    html("span", `summary-value ${withYearly >= 0 ? "pos" : "neg"}`, signed(withYearly)),
  );
  const parts = html("div", "summary-parts");
  const part = (label, value, cls) => {
    const el = html("div", "summary-part");
    el.append(html("span", "summary-label", label), html("span", `summary-num ${cls}`, value));
    parts.appendChild(el);
  };
  part("Příjmy / měs.", `+${money(Math.round(income))}`, "pos");
  part("Výdaje / měs.", `−${money(Math.round(expenses))}`, "neg");
  part("Bez ročních plateb", signed(balance), balance >= 0 ? "pos" : "neg");
  const note = html("p", "summary-note",
    `Roční platby ${money(yearlyOut)} / rok počítané jako ${money(Math.round(yearlyOut / 12))} měsíčně.`);
  box.replaceChildren(main, parts, note);
}

// Costs and income of each property. A payment may be split between
// properties (property_shares); yearly payments count as 1/12 a month.
function propertyItems(id) {
  const items = [];
  for (const r of state.data.regular || []) {
    const share = (r.property_shares || {})[id];
    if (!share || r.paused) continue;
    const amount = r.amount === null ? null : r.amount * share;
    items.push({ ...r, share, allocated: amount });
  }
  return items;
}

function propertyTotals(id) {
  const items = propertyItems(id);
  const cost = items.filter((r) => r.source !== "income");
  const income = items.filter((r) => r.source === "income");
  const monthly = (list) => list.filter((r) => r.frequency !== "yearly").reduce((t, r) => t + (r.allocated ?? 0), 0);
  const yearly = (list) => list.filter((r) => r.frequency === "yearly").reduce((t, r) => t + (r.allocated ?? 0), 0);
  const costMonth = monthly(cost) + yearly(cost) / 12;
  const incomeMonth = monthly(income) + yearly(income) / 12;
  return { items, cost, income, costMonth, incomeMonth, costYearly: yearly(cost), balance: incomeMonth - costMonth };
}

function renderProperties() {
  const properties = state.data.properties || [];
  document.getElementById("properties-panel").hidden = !properties.length;
  const grid = document.getElementById("properties");
  grid.replaceChildren();
  for (const p of properties) {
    const t = propertyTotals(p.id);
    const tile = html("button", "property-tile");
    tile.type = "button";
    const balance = Math.round(t.balance);
    tile.append(
      html("span", "property-name", p.name),
      html("span", `property-cost ${balance >= 0 ? "pos" : "neg"}`, `${balance >= 0 ? "+" : "−"}${money(Math.abs(balance))}`),
      html("span", "property-unit", "bilance / měs."),
    );
    const lines = [`náklady −${money(Math.round(t.costMonth))} / měs.`];
    if (t.incomeMonth) lines.push(`příjem +${money(Math.round(t.incomeMonth))} / měs.`);
    if (t.costYearly) lines.push(`vč. ročních ${money(Math.round(t.costYearly))} / rok`);
    for (const line of lines) tile.append(html("span", "property-sub", line));
    tile.addEventListener("click", () => openProperty(p));
    grid.appendChild(tile);
  }
}

function openProperty(p) {
  const byId = Object.fromEntries(state.data.nodes.map((x) => [x.id, x]));
  const t = propertyTotals(p.id);
  document.getElementById("node-dialog-title").textContent = p.name;
  const summary = document.getElementById("node-dialog-summary");
  const strip = html("div", "balance-strip");
  const tile = (label, value, cls) => {
    const el = html("div", `balance-tile ${cls}`);
    el.append(html("span", "balance-label", label), html("span", "balance-value", value));
    strip.appendChild(el);
  };
  tile("Náklady měsíčně", `−${money(Math.round(t.costMonth))}`, "out");
  tile("Příjmy měsíčně", `+${money(Math.round(t.incomeMonth))}`, "in");
  tile("Bilance měsíčně", `${t.balance >= 0 ? "+" : "−"}${money(Math.round(Math.abs(t.balance)))}`, t.balance >= 0 ? "in" : "out");
  summary.replaceChildren(strip, html("p", "statement-note", "Roční platby jsou v měsíčních součtech jako 1/12."));

  const body = html("div");
  const section = (title, items, suffix) => {
    if (!items.length) return;
    const rows = [...items].sort((a, b) => (b.allocated ?? 0) - (a.allocated ?? 0)).map((m) => {
      const tr = html("tr");
      const from = m.source === "income" ? byId[m.target]?.name : byId[m.source]?.name;
      const shareText = m.share < 1 ? `podíl ${Math.round(m.share * 100)} % z ${money(m.amount)}` : null;
      tr.append(
        cell("", html("div", "cell-main", m.payee || "?"),
          html("div", "cell-sub", [m.source === "income" ? `na ${from}` : `z ${from}`, m.due ? `splatnost ${m.due}` : null, shareText]
            .filter(Boolean).join(" · "))),
        cell("", m.check ? checkBadge(m) : html("span", "cell-sub", "—")),
        cell("num", m.allocated === null ? "chybí" : `${m.approximate ? "≈ " : ""}${money(Math.round(m.allocated * 100) / 100)}`),
      );
      return tr;
    });
    const total = items.reduce((s, r) => s + (r.allocated ?? 0), 0);
    const w = table([["Platba"], ["Výpisy"], ["Částka", "num"]], rows, ["58%", "20%", "22%"]);
    const foot = html("tr", "total-row");
    foot.append(html("td", "", "Celkem"), html("td"), html("td", "num", `${money(Math.round(total * 100) / 100)}${suffix}`));
    w.querySelector("table").appendChild(html("tfoot")).appendChild(foot);
    const head = html("h4", "group-title");
    head.append(html("span", "", title));
    body.append(head, w);
  };
  section("Náklady měsíčně", t.cost.filter((r) => r.frequency !== "yearly"), "");
  section("Roční náklady", t.cost.filter((r) => r.frequency === "yearly"), " / rok");
  section("Příjmy měsíčně", t.income.filter((r) => r.frequency !== "yearly"), "");
  if (!t.items.length) body.append(html("p", "empty", "Zatím žádné platby."));
  document.getElementById("node-dialog-body").replaceChildren(body);
  document.getElementById("node-dialog").showModal();
}

function renderOpenPoints() {
  const points = state.data.open_points || [];
  document.getElementById("open-panel").hidden = !points.length;
  const byId = Object.fromEntries(state.data.nodes.map((n) => [n.id, n]));
  const list = document.getElementById("open-points");
  list.replaceChildren();
  for (const p of points) {
    const li = html("li");
    const dot = html("span", "dot");
    dot.style.background = "#e0a100";
    const text = html("span", "grow");
    const account = byId[p.account];
    text.append(
      html("span", "", p.title),
      html("br"),
      html("span", "muted", [account?.name, p.since ? `od ${czDate(p.since)}` : null].filter(Boolean).join(" · ")),
      html("br"),
      html("span", "open-text", p.text),
    );
    li.append(dot, text);
    list.appendChild(li);
  }
}

// Real movements from statements, once there are any.
function renderMovements() {
  const { nodes, basis } = state.data;
  const panel = document.getElementById("movements-panel");
  panel.hidden = basis !== "movements";
  if (panel.hidden) return;
  const byId = Object.fromEntries(nodes.map((n) => [n.id, n]));
  const list = html("ul", "list");
  for (const m of state.data.movements) list.appendChild(paymentItem(m, byId));
  document.getElementById("movements").replaceChildren(list);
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
  renderSummary();
  renderFlow();
  renderOpenPoints();
  renderBanks();
  renderProperties();
  renderMovements();
}

function showLogin(message = "") {
  cancelAnimationFrame(state.frame);
  state.data = null;
  document.getElementById("app").hidden = true;
  document.getElementById("login").hidden = false;
  document.getElementById("login-error").textContent = message;
  const form = document.getElementById("login-form");
  (form.elements.username.value ? form.elements.password : form.elements.username).focus();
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
    // With a user name, the key comes from the name and the password together
    // (see secret() in financeflow/crypto.py).
    const username = form.elements.username.value.trim().toLowerCase();
    const password = form.elements.password.value;
    const key = await deriveKey(envelope.username ? `${username}\n${password}` : password, envelope);
    let data;
    try {
      data = await decrypt(envelope, key);
    } catch (_) {
      throw new Error(envelope.username ? "Špatný e-mail nebo heslo." : "Špatné heslo.");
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

{
  const dialog = document.getElementById("node-dialog");
  document.getElementById("node-dialog-close").addEventListener("click", () => dialog.close());
  // A click on the backdrop (outside the box) closes it too.
  dialog.addEventListener("click", (event) => { if (event.target === dialog) dialog.close(); });
}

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
