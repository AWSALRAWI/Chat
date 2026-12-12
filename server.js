const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { WebSocketServer } = require("ws");

const PORT = process.env.PORT || 3000;
const DATA_FILE = path.join(__dirname, "data.json");
const GENERAL = "#general";

// ---------- storage (JSON file; on free hosting it resets on redeploy/restart) ----------
let db = { users: {}, sessions: {}, messages: [] };
try { db = Object.assign(db, JSON.parse(fs.readFileSync(DATA_FILE, "utf8"))); } catch (e) {}
let saveTimer = null;
function save() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    fs.writeFile(DATA_FILE, JSON.stringify(db), () => {});
  }, 500);
}

// ---------- helpers ----------
const hash = (p, salt) => crypto.scryptSync(p, salt, 32).toString("hex");
const validUser = (u) => typeof u === "string" && /^[a-z0-9_]{3,20}$/.test(u);
const validPass = (p) => typeof p === "string" && p.length >= 6 && p.length <= 100;

const clients = new Map(); // ws -> username
function online() { return [...new Set(clients.values())]; }
function send(ws, obj) { if (ws.readyState === 1) ws.send(JSON.stringify(obj)); }
function broadcast(obj) { for (const ws of clients.keys()) send(ws, obj); }
function sendTo(user, obj) { for (const [ws, u] of clients) if (u === user) send(ws, obj); }
function usersList() { return Object.keys(db.users).sort(); }

function historyFor(u) {
  return db.messages.filter((m) => m.to === GENERAL || m.to === u || m.from === u).slice(-1000);
}

// ---------- HTTP ----------
const html = () => fs.readFileSync(path.join(__dirname, "index.html"));
const server = http.createServer((req, res) => {
  const url = req.url.split("?")[0];
  if (url === "/health") { res.writeHead(200); return res.end("ok"); }
  if (url === "/manifest.json") {
    res.writeHead(200, { "Content-Type": "application/manifest+json" });
    return res.end(JSON.stringify({ name: "دردشة", short_name: "دردشة", lang: "ar", dir: "rtl", start_url: "/", display: "standalone", background_color: "#2a8bd8", theme_color: "#2a8bd8", icons: [{ src: "/icon.svg", sizes: "any", type: "image/svg+xml", purpose: "any maskable" }] }));
  }
  if (url === "/icon.svg") {
    res.writeHead(200, { "Content-Type": "image/svg+xml" });
    return res.end('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"><rect width="512" height="512" fill="#2a8bd8"/><path d="M256 130c-80 0-140 52-140 118 0 38 20 70 52 92l-10 52 56-30c13 3 28 5 42 5 80 0 140-52 140-118S336 130 256 130z" fill="#fff"/></svg>');
  }
  if (url === "/sw.js") {
    res.writeHead(200, { "Content-Type": "application/javascript", "Service-Worker-Allowed": "/" });
    return res.end("self.addEventListener('fetch',()=>{});");
  }
  res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "X-Content-Type-Options": "nosniff" });
  res.end(html());
});

// ---------- WebSocket ----------
const wss = new WebSocketServer({ server, maxPayload: 8 * 1024 });

function login(ws, user) {
  clients.set(ws, user);
  const token = crypto.randomBytes(24).toString("hex");
  db.sessions[token] = user; save();
  send(ws, { t: "auth", u: user, token });
  send(ws, { t: "hist", msgs: historyFor(user), users: usersList(), online: online() });
  broadcast({ t: "presence", users: usersList(), online: online() });
}

wss.on("connection", (ws) => {
  let fails = 0;
  let last = 0;
  ws.isAlive = true;
  ws.on("pong", () => (ws.isAlive = true));

  ws.on("message", (raw) => {
    let d;
    try { d = JSON.parse(raw); } catch (e) { return; }
    if (!d || typeof d !== "object") return;
    const me = clients.get(ws);

    if (!me) {
      if (fails >= 10) return ws.close();
      if (d.t === "signup") {
        const u = String(d.u || "").toLowerCase();
        if (!validUser(u)) return send(ws, { t: "err", m: "اسم المستخدم: 3-20 حرف إنجليزي أو أرقام أو _" });
        if (!validPass(d.p)) return send(ws, { t: "err", m: "كلمة السر لازم 6 أحرف على الأقل" });
        if (db.users[u]) return send(ws, { t: "err", m: "الاسم مستخدم، اختر غيره" });
        const salt = crypto.randomBytes(16).toString("hex");
        db.users[u] = { salt, hash: hash(d.p, salt), created: Date.now() };
        save();
        return login(ws, u);
      }
      if (d.t === "login") {
        const u = String(d.u || "").toLowerCase();
        const rec = db.users[u];
        if (!rec || typeof d.p !== "string") { fails++; return send(ws, { t: "err", m: "اسم المستخدم أو كلمة السر غلط" }); }
        const a = Buffer.from(hash(d.p, rec.salt), "hex"), b = Buffer.from(rec.hash, "hex");
        if (!crypto.timingSafeEqual(a, b)) { fails++; return send(ws, { t: "err", m: "اسم المستخدم أو كلمة السر غلط" }); }
        return login(ws, u);
      }
      if (d.t === "token") {
        const u = db.sessions[d.token];
        if (u && db.users[u]) return login(ws, u);
        return send(ws, { t: "noauth" });
      }
      return;
    }

    if (d.t === "msg") {
      const text = String(d.text || "").trim().slice(0, 2000);
      const to = String(d.to || "");
      if (!text) return;
      if (to !== GENERAL && !db.users[to]) return;
      const now = Date.now();
      if (now - last < 300) return; // slow down spam
      last = now;
      const m = { id: crypto.randomBytes(6).toString("hex"), from: me, to, text, ts: now };
      db.messages.push(m);
      if (db.messages.length > 20000) db.messages.splice(0, db.messages.length - 20000);
      save();
      if (to === GENERAL) broadcast({ t: "msg", m });
      else { sendTo(to, { t: "msg", m }); if (to !== me) sendTo(me, { t: "msg", m }); }
    } else if (d.t === "logout") {
      delete db.sessions[d.token]; save();
    }
  });

  ws.on("close", () => {
    const u = clients.get(ws);
    clients.delete(ws);
    if (u) broadcast({ t: "presence", users: usersList(), online: online() });
  });
  ws.on("error", () => {});
});

// keep connections alive & drop dead ones
setInterval(() => {
  for (const ws of wss.clients) {
    if (!ws.isAlive) { ws.terminate(); continue; }
    ws.isAlive = false; ws.ping();
  }
}, 25000);

server.listen(PORT, () => console.log("Chat running on port " + PORT));
