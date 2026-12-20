const express = require("express");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const app = express();
const PORT = parseInt(process.env.PORT, 10) || 3000;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");
const DB_FILE = path.join(DATA_DIR, "db.json");

// Environment variables (never hardcode secrets in client or APK)
const ADMIN_PASSWORD = (process.env.ADMIN_PASSWORD || "").trim();
const RESELLER_PASSWORD = (process.env.RESELLER_PASSWORD || "").trim();
const ONESIGNAL_APP_ID = (process.env.ONESIGNAL_APP_ID || "").trim();
const ONESIGNAL_REST_API_KEY = (process.env.ONESIGNAL_REST_API_KEY || "").trim();
const TELEGRAM_BOT_TOKEN = (process.env.TELEGRAM_BOT_TOKEN || "").trim();
const TELEGRAM_CHAT_ID = (process.env.TELEGRAM_CHAT_ID || "").trim();
const DISCORD_WEBHOOK_URL = (process.env.DISCORD_WEBHOOK_URL || "").trim();
const APP_SIGNATURE_HASH = (process.env.APP_SIGNATURE_HASH || "").trim().toLowerCase();

app.set("trust proxy", true);
app.use(express.json({ limit: "8mb" }));

// CORS for Android app / external clients
app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Admin-Token");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

// ------------------------------------------------------------------
// Default DB structure (backward compatible with existing NDX PANEL)
// ------------------------------------------------------------------
function defaultDb() {
  return {
    keys: {},
    functions: {},
    scheduledPushes: [],
    logs: [],
    config: {
      security: {
        floatingControl: true,
        floatingStealth: false,
        loginStealth: false,
        updatedAt: Date.now()
      },
      maintenance: {
        enabled: false,
        title: "Under Maintenance",
        message: "Server upgrade in progress. Please check back shortly.",
        eta: "",
        updatedAt: Date.now()
      },
      support: {
        telegram: "",
        whatsapp: "",
        message: "Need help with your key or app?",
        updatedAt: Date.now()
      }
    }
  };
}

function ensureDataDir() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

function normalizeDb(parsed) {
  if (!parsed || typeof parsed !== "object") return defaultDb();
  if (!parsed.keys || typeof parsed.keys !== "object") parsed.keys = {};
  if (!parsed.functions || typeof parsed.functions !== "object") parsed.functions = {};
  if (!Array.isArray(parsed.scheduledPushes)) parsed.scheduledPushes = [];
  if (!Array.isArray(parsed.logs)) parsed.logs = [];
  if (!parsed.config || typeof parsed.config !== "object") parsed.config = {};
  if (!parsed.config.security) {
    parsed.config.security = {
      floatingControl: true,
      floatingStealth: false,
      loginStealth: false,
      updatedAt: Date.now()
    };
  }
  if (!parsed.config.maintenance) {
    parsed.config.maintenance = {
      enabled: false,
      title: "Under Maintenance",
      message: "Server upgrade in progress. Please check back shortly.",
      eta: "",
      updatedAt: Date.now()
    };
  }
  if (!parsed.config.support) {
    parsed.config.support = {
      telegram: "",
      whatsapp: "",
      message: "Need help with your key or app?",
      updatedAt: Date.now()
    };
  }
  return parsed;
}

function loadDb() {
  ensureDataDir();
  if (!fs.existsSync(DB_FILE)) {
    const init = defaultDb();
    saveDb(init);
    return init;
  }
  try {
    const raw = fs.readFileSync(DB_FILE, "utf8");
    return normalizeDb(JSON.parse(raw));
  } catch (err) {
    console.error("Failed to read DB file, resetting:", err.message);
    return defaultDb();
  }
}

function saveDb(data) {
  ensureDataDir();
  const tmpFile = DB_FILE + ".tmp";
  fs.writeFileSync(tmpFile, JSON.stringify(data, null, 2), "utf8");
  fs.renameSync(tmpFile, DB_FILE);
}

let db = loadDb();

// ------------------------------------------------------------------
// Helpers: IP, Audit Log, Telegram/Discord Alerts, Rate Limiter
// ------------------------------------------------------------------
function getClientIp(req) {
  const xf = String(req.headers["x-forwarded-for"] || "").split(",")[0].trim();
  return xf || (req.socket && req.socket.remoteAddress) || "unknown";
}

function addLog(type, message, meta = {}) {
  const entry = {
    id: "log_" + Date.now() + "_" + crypto.randomBytes(2).toString("hex"),
    type: String(type || "info"),
    message: String(message || ""),
    meta,
    at: Date.now()
  };
  db.logs.unshift(entry);
  if (db.logs.length > 100) db.logs = db.logs.slice(0, 100);
}

async function sendAdminAlert(text) {
  const msg = `[NDX PANEL] ${text}`;
  const tasks = [];
  if (TELEGRAM_BOT_TOKEN && TELEGRAM_CHAT_ID) {
    tasks.push(
      fetch(`https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendMessage`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          chat_id: TELEGRAM_CHAT_ID,
          text: msg,
          disable_web_page_preview: true
        })
      }).catch(() => {})
    );
  }
  if (DISCORD_WEBHOOK_URL) {
    tasks.push(
      fetch(DISCORD_WEBHOOK_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ content: msg })
      }).catch(() => {})
    );
  }
  if (tasks.length) await Promise.allSettled(tasks);
}

// Anti-brute-force rate limiter: 5 fails / 5 min -> 10 min block
const failTracker = new Map();
const MAX_FAILS = 5;
const FAIL_WINDOW_MS = 5 * 60 * 1000;
const BLOCK_MS = 10 * 60 * 1000;

function checkRateLimit(bucket, ip) {
  const k = `${bucket}:${ip}`;
  const rec = failTracker.get(k);
  const now = Date.now();
  if (!rec) return { blocked: false };
  if (rec.blockedUntil && now < rec.blockedUntil) {
    return { blocked: true, retryAfterSec: Math.ceil((rec.blockedUntil - now) / 1000) };
  }
  if (now - rec.firstAt > FAIL_WINDOW_MS) {
    failTracker.delete(k);
  }
  return { blocked: false };
}

function recordFail(bucket, ip) {
  const k = `${bucket}:${ip}`;
  const now = Date.now();
  let rec = failTracker.get(k);
  if (!rec || now - rec.firstAt > FAIL_WINDOW_MS) {
    rec = { count: 1, firstAt: now, blockedUntil: 0 };
  } else {
    rec.count += 1;
  }
  if (rec.count >= MAX_FAILS) {
    rec.blockedUntil = now + BLOCK_MS;
    addLog("rate_limit", `IP blocked (${bucket}): ${ip}`, { ip, bucket });
    sendAdminAlert(`Brute-force cooldown triggered on ${bucket} from IP ${ip}`);
  }
  failTracker.set(k, rec);
}

function clearFail(bucket, ip) {
  failTracker.delete(`${bucket}:${ip}`);
}

function compareVersions(vA, vB) {
  const a = String(vA || "0").split(".").map(n => parseInt(n, 10) || 0);
  const b = String(vB || "0").split(".").map(n => parseInt(n, 10) || 0);
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const x = a[i] || 0;
    const y = b[i] || 0;
    if (x !== y) return x - y;
  }
  return 0;
}

// ------------------------------------------------------------------
// OneSignal v2 Rich / Targeted / Scheduled Push Helper
// ------------------------------------------------------------------
async function sendOneSignalPush(opts = {}) {
  if (!ONESIGNAL_APP_ID || !ONESIGNAL_REST_API_KEY) {
    return {
      configured: false,
      ok: false,
      error: "Set ONESIGNAL_APP_ID and ONESIGNAL_REST_API_KEY in Railway Variables"
    };
  }
  const title = String(opts.title || "NDX Panel").trim();
  const message = String(opts.message || "").trim();
  const imageUrl = String(opts.imageUrl || "").trim();
  const clickUrl = String(opts.clickUrl || "").trim();
  const targetKey = String(opts.targetKey || "").trim().toUpperCase();

  if (!message) {
    return { configured: true, ok: false, error: "Message is required" };
  }

  const payload = {
    app_id: ONESIGNAL_APP_ID,
    target_channel: "push",
    headings: { en: title },
    contents: { en: message }
  };

  if (targetKey) {
    payload.include_aliases = { external_id: [targetKey] };
  } else {
    payload.included_segments = ["Total Subscriptions"];
  }

  if (imageUrl && /^https?:\/\//i.test(imageUrl)) {
    payload.big_picture = imageUrl;
    payload.ios_attachments = { banner: imageUrl };
    payload.chrome_web_image = imageUrl;
  }

  if (clickUrl && /^https?:\/\//i.test(clickUrl)) {
    payload.url = clickUrl;
  }

  try {
    const resp = await fetch("https://api.onesignal.com/notifications", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Authorization": "Key " + ONESIGNAL_REST_API_KEY
      },
      body: JSON.stringify(payload)
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      return {
        configured: true,
        ok: false,
        status: resp.status,
        error: (data.errors && data.errors[0]) || JSON.stringify(data)
      };
    }
    return {
      configured: true,
      ok: true,
      id: data.id || "",
      recipients: data.recipients || 0,
      target: targetKey || "ALL"
    };
  } catch (err) {
    return { configured: true, ok: false, error: err.message };
  }
}

// ------------------------------------------------------------------
// Admin & Reseller Auth (ADMIN_PASSWORD + optional RESELLER_PASSWORD)
// ------------------------------------------------------------------
const activeSessions = new Map(); // token -> { role: "admin"|"reseller", createdAt }

function extractToken(req) {
  const auth = req.headers.authorization || "";
  if (auth.startsWith("Bearer ")) return auth.slice(7).trim();
  if (req.headers["x-admin-token"]) return String(req.headers["x-admin-token"]).trim();
  if (req.query && req.query.token) return String(req.query.token).trim();
  return "";
}

function getSessionRole(req) {
  if (!ADMIN_PASSWORD) return "admin";
  const token = extractToken(req);
  if (!token) return null;
  const s = activeSessions.get(token);
  return s ? s.role : null;
}

function requireAdmin(req, res, next) {
  const role = getSessionRole(req);
  if (role === "admin") return next();
  return res.status(401).json({ error: "Unauthorized. Admin login required." });
}

function requireStaff(req, res, next) {
  const role = getSessionRole(req);
  if (role === "admin" || role === "reseller") {
    req.userRole = role;
    return next();
  }
  return res.status(401).json({ error: "Unauthorized. Login required." });
}

app.get("/api/admin/status", (req, res) => {
  const role = getSessionRole(req);
  res.json({
    authRequired: Boolean(ADMIN_PASSWORD),
    authenticated: Boolean(role),
    role: role || null,
    resellerEnabled: Boolean(RESELLER_PASSWORD),
    oneSignalConfigured: Boolean(ONESIGNAL_APP_ID && ONESIGNAL_REST_API_KEY),
    telegramConfigured: Boolean(TELEGRAM_BOT_TOKEN && TELEGRAM_CHAT_ID),
    discordConfigured: Boolean(DISCORD_WEBHOOK_URL),
    signatureCheckEnabled: Boolean(APP_SIGNATURE_HASH)
  });
});

app.post("/api/admin/login", (req, res) => {
  const ip = getClientIp(req);
  const rl = checkRateLimit("admin", ip);
  if (rl.blocked) {
    return res.status(429).json({ ok: false, error: `Too many attempts. Retry in ${rl.retryAfterSec}s.` });
  }
  if (!ADMIN_PASSWORD) {
    return res.json({ ok: true, authRequired: false, role: "admin", token: "" });
  }
  const pass = String((req.body && req.body.password) || "");
  let role = null;
  if (pass === ADMIN_PASSWORD) role = "admin";
  else if (RESELLER_PASSWORD && pass === RESELLER_PASSWORD) role = "reseller";

  if (!role) {
    recordFail("admin", ip);
    addLog("admin_fail", `Failed panel login from ${ip}`, { ip });
    saveDb(db);
    return res.status(401).json({ ok: false, error: "Wrong password" });
  }

  clearFail("admin", ip);
  const token = crypto.randomBytes(24).toString("hex");
  activeSessions.set(token, { role, createdAt: Date.now() });
  addLog("admin_login", `${role.toUpperCase()} logged in`, { ip, role });
  saveDb(db);
  broadcastState("state");
  sendAdminAlert(`${role.toUpperCase()} logged in from IP ${ip}`);
  return res.json({ ok: true, authRequired: true, role, token });
});

app.post("/api/admin/logout", (req, res) => {
  const token = extractToken(req);
  if (token) activeSessions.delete(token);
  res.json({ ok: true });
});

// ------------------------------------------------------------------
// Server-Sent Events (SSE) for real-time live sync
// ------------------------------------------------------------------
const sseClients = new Set();

function buildStateForRole(role) {
  if (role === "reseller") {
    return {
      keys: db.keys || {},
      functions: {},
      scheduledPushes: [],
      logs: (db.logs || []).filter(l => l.type.startsWith("key") || l.type === "login").slice(0, 30),
      config: { security: db.config.security || {} },
      role: "reseller"
    };
  }
  return { ...db, role: "admin" };
}

function broadcastState(eventName = "state") {
  for (const client of sseClients) {
    try {
      const payload = JSON.stringify(buildStateForRole(client.role));
      client.res.write(`event: ${eventName}\ndata: ${payload}\n\n`);
    } catch (_) {
      sseClients.delete(client);
    }
  }
}

app.get("/api/events", requireStaff, (req, res) => {
  res.setHeader("Content-Type", "text/event-stream");
  res.setHeader("Cache-Control", "no-cache");
  res.setHeader("Connection", "keep-alive");
  res.flushHeaders && res.flushHeaders();

  const client = { res, role: req.userRole || "admin" };
  res.write(`event: state\ndata: ${JSON.stringify(buildStateForRole(client.role))}\n\n`);
  sseClients.add(client);

  const keepAlive = setInterval(() => {
    try {
      res.write(": ping\n\n");
    } catch (_) {
      clearInterval(keepAlive);
      sseClients.delete(client);
    }
  }, 25000);

  req.on("close", () => {
    clearInterval(keepAlive);
    sseClients.delete(client);
  });
});

// ------------------------------------------------------------------
// Health, Stats & Public Client Endpoints
// ------------------------------------------------------------------
function computeStats() {
  const now = Date.now();
  const keysList = Object.values(db.keys || {});
  let active = 0;
  let frozen = 0;
  let expired = 0;
  let expiringSoon = 0;
  let online = 0;

  for (const k of keysList) {
    const isExpired = k.expiresAt && k.expiresAt > 0 && now > k.expiresAt;
    if (k.status === "FROZEN") frozen++;
    else if (isExpired) expired++;
    else active++;

    if (!isExpired && k.status !== "FROZEN" && k.expiresAt && k.expiresAt > now && (k.expiresAt - now) <= 24 * 3600 * 1000) {
      expiringSoon++;
    }
    if (k.lastLoginAt && (now - k.lastLoginAt) <= 15 * 60 * 1000) {
      online++;
    }
  }

  return {
    totalKeys: keysList.length,
    activeKeys: active,
    frozenKeys: frozen,
    expiredKeys: expired,
    expiringSoon,
    onlineNow: online,
    functionsCount: Object.keys(db.functions || {}).length,
    scheduledPending: (db.scheduledPushes || []).filter(p => p.status === "PENDING").length,
    logsCount: (db.logs || []).length,
    uptimeSec: Math.floor(process.uptime())
  };
}

app.get("/api/health", (req, res) => {
  res.json({
    ok: true,
    service: "ndx-panel-server",
    ...computeStats()
  });
});

app.get("/api/stats", requireStaff, (req, res) => {
  res.json({
    ok: true,
    ...computeStats(),
    integrations: {
      oneSignal: Boolean(ONESIGNAL_APP_ID && ONESIGNAL_REST_API_KEY),
      telegram: Boolean(TELEGRAM_BOT_TOKEN && TELEGRAM_CHAT_ID),
      discord: Boolean(DISCORD_WEBHOOK_URL),
      signatureCheck: Boolean(APP_SIGNATURE_HASH)
    }
  });
});

app.get("/api/logs", requireAdmin, (req, res) => {
  res.json(db.logs || []);
});

app.delete("/api/logs", requireAdmin, (req, res) => {
  db.logs = [];
  saveDb(db);
  broadcastState("state");
  res.json({ ok: true });
});

app.get("/api/public/config", (req, res) => {
  res.json(db.config || {});
});

app.get("/api/public/functions", (req, res) => {
  const appVer = String(req.query.version || "").trim();
  const out = {};
  for (const [id, fn] of Object.entries(db.functions || {})) {
    if (!fn) continue;
    if (fn.killSwitch) continue;
    if (appVer && fn.minVersion && compareVersions(appVer, fn.minVersion) < 0) continue;
    out[id] = fn;
  }
  res.json(out);
});

// Client key verification (rate-limited, maintenance-aware, tamper-checked)
app.post("/api/auth/verify", (req, res) => {
  const ip = getClientIp(req);
  const rl = checkRateLimit("verify", ip);
  if (rl.blocked) {
    return res.status(429).json({ valid: false, error: `Too many failed tries. Wait ${rl.retryAfterSec}s.` });
  }

  // Maintenance mode gate
  if (db.config && db.config.maintenance && db.config.maintenance.enabled) {
    return res.status(503).json({
      valid: false,
      maintenance: true,
      title: db.config.maintenance.title || "Under Maintenance",
      error: db.config.maintenance.message || "Server is under maintenance.",
      eta: db.config.maintenance.eta || ""
    });
  }

  const body = req.body || {};
  const rawKey = String(body.key || "").trim().toUpperCase();
  const deviceId = String(body.deviceId || "").trim();
  const deviceName = String(body.deviceName || "").trim();
  const deviceVersion = String(body.deviceVersion || "").trim();
  const buildId = String(body.buildId || "").trim();
  const appVersion = String(body.appVersion || "").trim();
  const signatureHash = String(body.signatureHash || "").trim().toLowerCase();

  // Optional APK signature / tamper verification
  if (APP_SIGNATURE_HASH && signatureHash && signatureHash !== APP_SIGNATURE_HASH) {
    addLog("tamper_alert", `Tampered APK blocked for key ${rawKey || "unknown"}`, { ip, deviceName });
    saveDb(db);
    sendAdminAlert(`Tamper Alert! Invalid APK signature from ${deviceName || ip} (key: ${rawKey || "N/A"})`);
    return res.status(403).json({ valid: false, tamper: true, error: "Modified app detected. Download official APK." });
  }

  if (!rawKey) {
    return res.status(400).json({ valid: false, error: "Key is required" });
  }

  const safeId = rawKey.replace(/[.#$\[\]]/g, "_");
  const item = db.keys[safeId];
  if (!item) {
    recordFail("verify", ip);
    addLog("invalid_key", `Invalid key tried: ${rawKey}`, { ip, deviceName });
    saveDb(db);
    broadcastState("state");
    return res.status(404).json({ valid: false, error: "Invalid key" });
  }
  if (item.status === "FROZEN") {
    return res.status(403).json({ valid: false, error: "Key is frozen by admin" });
  }

  const now = Date.now();
  if ((!item.expiresAt || item.expiresAt === 0) && item.durationMs > 0) {
    item.activatedAt = now;
    item.expiresAt = now + Number(item.durationMs);
  }

  if (item.expiresAt && item.expiresAt > 0 && now > item.expiresAt) {
    return res.status(403).json({ valid: false, error: "Key expired" });
  }

  if (item.maxDevices === 1 && deviceId) {
    if (item.deviceId && item.deviceId !== deviceId) {
      addLog("hwid_block", `HWID mismatch on ${item.key}`, { ip, deviceName });
      saveDb(db);
      return res.status(403).json({ valid: false, error: "Key already bound to another device" });
    }
    item.deviceId = deviceId;
  }

  const isFirstLogin = !item.firstLoginAt;
  if (isFirstLogin) item.firstLoginAt = now;
  if (deviceName) item.deviceName = deviceName;
  if (deviceVersion) item.deviceVersion = deviceVersion;
  if (buildId) item.buildId = buildId;
  if (appVersion) item.appVersion = appVersion;
  item.lastIp = ip;
  item.lastLoginAt = now;

  clearFail("verify", ip);
  db.keys[safeId] = item;
  addLog("login", `${item.key} logged in${deviceName ? " (" + deviceName + ")" : ""}`, { ip, key: item.key });
  saveDb(db);
  broadcastState("state");

  if (isFirstLogin) {
    sendAdminAlert(`New activation: ${item.key} on ${deviceName || "Unknown device"} (${deviceVersion || "Android"})`);
  }

  const floatingControl = !(db.config && db.config.security && db.config.security.floatingControl === false);
  return res.json({
    valid: true,
    keyId: safeId,
    key: item.key,
    tier: item.tier || "VIP",
    expiresAt: item.expiresAt || 0,
    durationMs: item.durationMs || 0,
    floatingControl,
    config: db.config || {}
  });
});

// ------------------------------------------------------------------
// Admin Full State
// ------------------------------------------------------------------
app.get("/api/state", requireStaff, (req, res) => {
  res.json(buildStateForRole(req.userRole || "admin"));
});

// ------------------------------------------------------------------
// Keys CRUD + Bulk Generator + HWID Reset
// ------------------------------------------------------------------
app.get("/api/keys", requireStaff, (req, res) => {
  res.json(db.keys || {});
});

function createKeyEntry(rawKey, body = {}) {
  const safeId = rawKey.replace(/[.#$\[\]]/g, "_");
  const entry = {
    key: rawKey,
    status: body.status || "ACTIVE",
    tier: body.tier === "FREE" ? "FREE" : "VIP",
    createdAt: Number(body.createdAt) || Date.now(),
    durationMs: Number(body.durationMs) || 0,
    durationText: body.durationText || "Lifetime",
    activatedAt: 0,
    expiresAt: 0,
    expiryNotified: false,
    maxDevices: body.maxDevices === 0 ? 0 : 1,
    deviceId: "",
    deviceName: "",
    deviceVersion: "",
    buildId: "",
    appVersion: "",
    lastIp: "",
    firstLoginAt: 0,
    lastLoginAt: 0
  };
  db.keys[safeId] = entry;
  return { id: safeId, item: entry };
}

app.post("/api/keys", requireStaff, (req, res) => {
  const body = req.body || {};
  const rawKey = String(body.key || "").trim().toUpperCase();
  if (!rawKey) return res.status(400).json({ error: "Key code required" });
  const created = createKeyEntry(rawKey, body);
  addLog("key_created", `Created key ${rawKey} (${created.item.durationText})`, { role: req.userRole });
  saveDb(db);
  broadcastState("state");
  res.status(201).json(created);
});

app.post("/api/keys/bulk", requireStaff, (req, res) => {
  const body = req.body || {};
  const count = Math.max(1, Math.min(100, parseInt(body.count, 10) || 10));
  const prefix = String(body.prefix || "NDX-").trim().toUpperCase().replace(/[^A-Z0-9_-]/g, "");
  const durationMs = Number(body.durationMs) || 0;
  const durationText = String(body.durationText || "Lifetime");
  const maxDevices = body.maxDevices === 0 ? 0 : 1;
  const tier = body.tier === "FREE" ? "FREE" : "VIP";

  const generated = [];
  for (let i = 0; i < count; i++) {
    const seg1 = crypto.randomBytes(2).toString("hex").toUpperCase();
    const seg2 = crypto.randomBytes(2).toString("hex").toUpperCase();
    const rawKey = `${prefix}${seg1}-${seg2}`;
    const c = createKeyEntry(rawKey, { durationMs, durationText, maxDevices, tier });
    generated.push(c.item.key);
  }
  addLog("key_bulk", `Generated ${generated.length} keys (${durationText})`, { role: req.userRole, count: generated.length });
  saveDb(db);
  broadcastState("state");
  res.status(201).json({ ok: true, count: generated.length, keys: generated });
});

app.patch("/api/keys/:id", requireStaff, (req, res) => {
  const id = req.params.id;
  if (!db.keys[id]) return res.status(404).json({ error: "Key not found" });
  const updates = { ...(req.body || {}) };
  if (updates.resetHwid) {
    updates.deviceId = "";
    updates.deviceName = "";
    delete updates.resetHwid;
    addLog("key_hwid_reset", `HWID reset on ${db.keys[id].key}`, { role: req.userRole });
  }
  db.keys[id] = { ...db.keys[id], ...updates };
  saveDb(db);
  broadcastState("state");
  res.json({ id, item: db.keys[id] });
});

app.delete("/api/keys/:id", requireStaff, (req, res) => {
  const id = req.params.id;
  if (db.keys[id]) {
    const kName = db.keys[id].key;
    delete db.keys[id];
    addLog("key_deleted", `Deleted key ${kName}`, { role: req.userRole });
    saveDb(db);
    broadcastState("state");
  }
  res.json({ ok: true, id });
});

// ------------------------------------------------------------------
// Functions CRUD (with killSwitch & minVersion)
// ------------------------------------------------------------------
app.get("/api/functions", requireAdmin, (req, res) => {
  res.json(db.functions || {});
});

app.post("/api/functions", requireAdmin, (req, res) => {
  const body = req.body || {};
  const id = String(body.id || "fn_" + Date.now());
  const steps = Array.isArray(body.steps) ? body.steps : [];
  if (!body.name || steps.length === 0) {
    return res.status(400).json({ error: "Name and at least one step are required" });
  }
  const entry = {
    id,
    name: String(body.name).trim(),
    description: String(body.description || "Configured switch").trim(),
    gameType: String(body.gameType || "Free Fire Max").trim(),
    packageName: String(body.packageName || "com.dts.freefiremax").trim(),
    minVersion: String(body.minVersion || "").trim(),
    killSwitch: Boolean(body.killSwitch),
    searchHex: String(steps[0].searchHex || ""),
    replaceHex: String(steps[0].replaceHex || ""),
    steps: steps.map(s => ({
      searchHex: String((s && s.searchHex) || "").trim(),
      replaceHex: String((s && s.replaceHex) || "").trim()
    })),
    frozen: Boolean(body.frozen),
    createdAt: Number(body.createdAt) || Date.now()
  };
  db.functions[id] = entry;
  addLog("function_saved", `Saved function ${entry.name}`, {});
  saveDb(db);
  broadcastState("state");
  res.status(201).json({ id, item: entry });
});

app.patch("/api/functions/:id", requireAdmin, (req, res) => {
  const id = req.params.id;
  if (!db.functions[id]) return res.status(404).json({ error: "Function not found" });
  db.functions[id] = { ...db.functions[id], ...(req.body || {}) };
  saveDb(db);
  broadcastState("state");
  res.json({ id, item: db.functions[id] });
});

app.delete("/api/functions/:id", requireAdmin, (req, res) => {
  const id = req.params.id;
  if (db.functions[id]) {
    const fnName = db.functions[id].name;
    delete db.functions[id];
    addLog("function_deleted", `Deleted function ${fnName}`, {});
    saveDb(db);
    broadcastState("state");
  }
  res.json({ ok: true, id });
});

// ------------------------------------------------------------------
// Scheduled Pushes Queue
// ------------------------------------------------------------------
app.get("/api/pushes/scheduled", requireAdmin, (req, res) => {
  res.json(db.scheduledPushes || []);
});

app.delete("/api/pushes/scheduled/:id", requireAdmin, (req, res) => {
  const id = req.params.id;
  db.scheduledPushes = (db.scheduledPushes || []).filter(p => p.id !== id);
  saveDb(db);
  broadcastState("state");
  res.json({ ok: true, id });
});

// ------------------------------------------------------------------
// Backup Export / Import (JSON)
// ------------------------------------------------------------------
app.get("/api/backup/export", requireAdmin, (req, res) => {
  res.setHeader("Content-Type", "application/json");
  res.setHeader("Content-Disposition", `attachment; filename="ndx-panel-backup-${Date.now()}.json"`);
  res.send(JSON.stringify(db, null, 2));
});

app.post("/api/backup/import", requireAdmin, (req, res) => {
  const payload = req.body;
  if (!payload || typeof payload !== "object" || (!payload.keys && !payload.config && !payload.functions)) {
    return res.status(400).json({ error: "Invalid backup JSON format" });
  }
  db = normalizeDb(payload);
  addLog("backup_restored", "Database backup restored", {
    keys: Object.keys(db.keys).length,
    functions: Object.keys(db.functions).length
  });
  saveDb(db);
  broadcastState("state");
  sendAdminAlert("Database backup restored via Admin Deck");
  res.json({ ok: true, stats: computeStats() });
});

// ------------------------------------------------------------------
// Config CRUD (security, theme, branding, notification, forceUpdate, promoLink, maintenance, support)
// ------------------------------------------------------------------
const ALLOWED_SECTIONS = new Set([
  "security",
  "theme",
  "branding",
  "notification",
  "forceUpdate",
  "promoLink",
  "maintenance",
  "support"
]);

app.get("/api/config", requireAdmin, (req, res) => {
  res.json(db.config || {});
});

app.put("/api/config/:section", requireAdmin, async (req, res) => {
  const section = req.params.section;
  if (!ALLOWED_SECTIONS.has(section)) {
    return res.status(400).json({ error: "Invalid config section" });
  }
  const body = req.body || {};
  db.config[section] = { ...body, updatedAt: Date.now() };
  addLog("config_updated", `Updated config: ${section}`, { section });
  saveDb(db);
  broadcastState("state");

  if (section === "maintenance") {
    sendAdminAlert(`Maintenance mode turned ${body.enabled ? "ON" : "OFF"}`);
  }

  let oneSignal = null;
  let scheduled = null;
  if (section === "notification" && db.config.notification.enabled && !db.config.notification.frozen) {
    const title = String(db.config.notification.title || "NDX Panel").trim();
    const message = String(db.config.notification.message || "").trim();
    const imageUrl = String(db.config.notification.imageUrl || "").trim();
    const clickUrl = String(db.config.notification.clickUrl || "").trim();
    const targetKey = String(db.config.notification.targetKey || "").trim().toUpperCase();
    const sendAtRaw = String(db.config.notification.sendAt || "").trim();

    if (message) {
      const sendAtMs = sendAtRaw ? Date.parse(sendAtRaw) : 0;
      if (sendAtMs && sendAtMs > Date.now() + 10000) {
        scheduled = {
          id: "sch_" + Date.now() + "_" + crypto.randomBytes(2).toString("hex"),
          title,
          message,
          imageUrl,
          clickUrl,
          targetKey,
          sendAt: sendAtMs,
          status: "PENDING",
          createdAt: Date.now()
        };
        db.scheduledPushes.unshift(scheduled);
        addLog("push_scheduled", `Scheduled push "${title}" for ${new Date(sendAtMs).toISOString()}`, {});
        saveDb(db);
        broadcastState("state");
      } else {
        oneSignal = await sendOneSignalPush({ title, message, imageUrl, clickUrl, targetKey });
        addLog(
          oneSignal.ok ? "push_sent" : "push_error",
          oneSignal.ok
            ? `Push sent: "${title}" -> ${oneSignal.target}`
            : `Push failed: ${oneSignal.error}`,
          { target: targetKey || "ALL" }
        );
        saveDb(db);
        broadcastState("state");
        if (oneSignal.ok) {
          sendAdminAlert(`Push sent: "${title}" to ${oneSignal.target}`);
        }
      }
    }
  }
  res.json({ section, data: db.config[section], oneSignal, scheduled });
});

app.patch("/api/config/:section", requireAdmin, (req, res) => {
  const section = req.params.section;
  if (!ALLOWED_SECTIONS.has(section)) {
    return res.status(400).json({ error: "Invalid config section" });
  }
  db.config[section] = { ...(db.config[section] || {}), ...(req.body || {}), updatedAt: Date.now() };
  saveDb(db);
  broadcastState("state");
  res.json({ section, data: db.config[section] });
});

app.delete("/api/config/:section", requireAdmin, (req, res) => {
  const section = req.params.section;
  if (!ALLOWED_SECTIONS.has(section)) {
    return res.status(400).json({ error: "Invalid config section" });
  }
  delete db.config[section];
  saveDb(db);
  broadcastState("state");
  res.json({ ok: true, section });
});

// ------------------------------------------------------------------
// Background Scheduler: Scheduled Pushes + 1h Auto Key Expiry Reminder
// ------------------------------------------------------------------
setInterval(async () => {
  const now = Date.now();
  let dirty = false;

  // 1. Due scheduled pushes
  for (const job of db.scheduledPushes || []) {
    if (job.status === "PENDING" && job.sendAt && now >= job.sendAt) {
      job.status = "SENDING";
      const res = await sendOneSignalPush({
        title: job.title,
        message: job.message,
        imageUrl: job.imageUrl,
        clickUrl: job.clickUrl,
        targetKey: job.targetKey
      });
      job.status = res.ok ? "SENT" : "FAILED";
      job.result = res.ok ? `recipients=${res.recipients}` : res.error;
      job.sentAt = Date.now();
      addLog(res.ok ? "push_sent" : "push_error", `Scheduled push ${job.status}: "${job.title}"`, {});
      dirty = true;
    }
  }
  if (db.scheduledPushes.length > 50) {
    db.scheduledPushes = db.scheduledPushes.slice(0, 50);
    dirty = true;
  }

  // 2. Auto expiry reminder (within 1 hour of expiring)
  if (ONESIGNAL_APP_ID && ONESIGNAL_REST_API_KEY) {
    for (const [id, item] of Object.entries(db.keys || {})) {
      if (
        item &&
        item.status !== "FROZEN" &&
        !item.expiryNotified &&
        item.expiresAt &&
        item.expiresAt > now &&
        (item.expiresAt - now) <= 60 * 60 * 1000
      ) {
        item.expiryNotified = true;
        db.keys[id] = item;
        dirty = true;
        await sendOneSignalPush({
          title: "Key Expiring Soon",
          message: `Your key ${item.key} will expire in under 1 hour.`,
          targetKey: item.key
        });
        addLog("expiry_notice", `Sent 1h expiry reminder to ${item.key}`, {});
      }
    }
  }

  if (dirty) {
    saveDb(db);
    broadcastState("state");
  }
}, 30000);

// Serve static Admin Panel & PWA assets
app.use(express.static(path.join(__dirname, "public")));

app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`NDX PANEL Server running on http://0.0.0.0:${PORT}`);
  console.log(`Data directory: ${DATA_DIR}`);
  console.log(`Admin password: ${ADMIN_PASSWORD ? "ENABLED" : "DISABLED"}`);
  console.log(`Reseller password: ${RESELLER_PASSWORD ? "ENABLED" : "DISABLED"}`);
  console.log(`OneSignal push: ${(ONESIGNAL_APP_ID && ONESIGNAL_REST_API_KEY) ? "ENABLED" : "NOT CONFIGURED"}`);
  console.log(`Telegram alert: ${(TELEGRAM_BOT_TOKEN && TELEGRAM_CHAT_ID) ? "ENABLED" : "DISABLED"}`);
  console.log(`Discord alert: ${DISCORD_WEBHOOK_URL ? "ENABLED" : "DISABLED"}`);
  console.log(`APK signature check: ${APP_SIGNATURE_HASH ? "ENABLED" : "DISABLED"}`);
  sendAdminAlert("Server started online.");
});
