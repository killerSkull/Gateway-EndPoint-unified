// ============================================================
//  Capa de persistencia SQLite (node:sqlite, integrado en Node 22+)
//  - api_keys: claves gw_ hasheadas (sha256) con scopes/expiración/límites
//  - requests: audit log de cada petición de inferencia (sin prompts en claro)
//  - settings: configuración global clave-valor (JSON)
// ============================================================

const { DatabaseSync } = require('node:sqlite');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const DATA_DIR = path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'gateway.db');
const LEGACY_KEYS_FILE = path.join(DATA_DIR, 'api-keys.json');

let db = null;
const stmts = {}; // prepared statements, creados una vez en initDb()

function sha256(text) {
  return crypto.createHash('sha256').update(String(text)).digest('hex');
}

// --- Defaults de settings (se siembran si no existen) ---
const DEFAULT_SETTINGS = {
  rate_limit_default: { requests: 60, window: 60 },     // por key (fallback)
  ip_rate_limit: { requests: 300, window: 60 },         // por IP
  admin_rate_limit: { requests: 600, window: 60 },      // peticiones con ADMIN_TOKEN
  provider_rate_limits: {},                             // { nombre: {requests, window} }
  jailbreak_enabled: true,
  jailbreak_action: 'log',                              // 'log' | 'block'
  retention_days: 30,
  maintenance_mode: false,
  inject_stream_usage: true,
  body_limit_mb: 10,
  lm_studio_enabled: true,                              // toggle local LM Studio
  llamacpp_enabled: true,                               // toggle local llama.cpp
};

function initDb() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  db = new DatabaseSync(DB_FILE);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = NORMAL;
    PRAGMA busy_timeout = 5000;
    PRAGMA foreign_keys = ON;
  `);

  db.exec(`
    CREATE TABLE IF NOT EXISTS api_keys (
      id                  TEXT PRIMARY KEY,
      name                TEXT NOT NULL,
      key_hash            TEXT NOT NULL UNIQUE,
      key_prefix          TEXT NOT NULL DEFAULT '',
      scopes              TEXT NOT NULL DEFAULT '["chat"]',
      rate_limit_requests INTEGER,
      rate_limit_window   INTEGER,
      is_active           INTEGER NOT NULL DEFAULT 1,
      created_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
      expires_at          TEXT,
      last_used_at        TEXT
    );

    CREATE TABLE IF NOT EXISTS requests (
      id            INTEGER PRIMARY KEY AUTOINCREMENT,
      api_key_id    TEXT REFERENCES api_keys(id) ON DELETE SET NULL,
      ip            TEXT,
      model         TEXT,
      provider      TEXT,
      status        INTEGER,
      latency_ms    INTEGER,
      tokens_input  INTEGER,
      tokens_output INTEGER,
      prompt_hash   TEXT,
      flagged       TEXT,
      error         TEXT,
      created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
    );
    CREATE INDEX IF NOT EXISTS idx_requests_created ON requests(created_at);
    CREATE INDEX IF NOT EXISTS idx_requests_key     ON requests(api_key_id, created_at);
    CREATE INDEX IF NOT EXISTS idx_requests_status  ON requests(status, created_at);

    CREATE TABLE IF NOT EXISTS settings (
      key        TEXT PRIMARY KEY,
      value      TEXT NOT NULL,
      updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
    );
  `);

  // --- Prepared statements ---
  stmts.getSetting = db.prepare(`SELECT value FROM settings WHERE key = ?`);
  stmts.setSetting = db.prepare(`
    INSERT INTO settings (key, value, updated_at) VALUES (?, ?, strftime('%Y-%m-%dT%H:%M:%fZ','now'))
    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
  `);
  stmts.findKeyByHash = db.prepare(`SELECT * FROM api_keys WHERE key_hash = ? AND is_active = 1`);
  stmts.listKeys = db.prepare(`SELECT id, name, key_prefix, scopes, rate_limit_requests, rate_limit_window, is_active, created_at, expires_at, last_used_at FROM api_keys ORDER BY created_at DESC`);
  stmts.insertKey = db.prepare(`
    INSERT INTO api_keys (id, name, key_hash, key_prefix, scopes, rate_limit_requests, rate_limit_window, is_active, created_at, expires_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  stmts.deleteKey = db.prepare(`DELETE FROM api_keys WHERE id = ?`);
  stmts.updateKeyActive = db.prepare(`UPDATE api_keys SET is_active = ? WHERE id = ?`);
  stmts.updateKeyLimits = db.prepare(`UPDATE api_keys SET rate_limit_requests = ?, rate_limit_window = ?, expires_at = ? WHERE id = ?`);
  stmts.touchLastUsed = db.prepare(`UPDATE api_keys SET last_used_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id = ?`);
  stmts.insertRequest = db.prepare(`
    INSERT INTO requests (api_key_id, ip, model, provider, status, latency_ms, tokens_input, tokens_output, prompt_hash, flagged, error)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  stmts.purgeChunk = db.prepare(`
    DELETE FROM requests WHERE id IN
      (SELECT id FROM requests WHERE created_at < datetime('now', ?) LIMIT 5000)
  `);
  stmts.keyUsage = db.prepare(`
    SELECT COUNT(*) AS total,
           SUM(COALESCE(tokens_input,0))  AS tokens_in,
           SUM(COALESCE(tokens_output,0)) AS tokens_out,
           MAX(created_at) AS last_request
    FROM requests WHERE api_key_id = ? AND created_at >= datetime('now', '-30 days')
  `);

  migrateLegacyKeys();
  seedSettings();
  return db;
}

// --- Settings ---
function getSetting(key, fallback) {
  const row = stmts.getSetting.get(key);
  if (!row) return fallback !== undefined ? fallback : DEFAULT_SETTINGS[key];
  try { return JSON.parse(row.value); } catch { return fallback; }
}

function setSetting(key, value) {
  stmts.setSetting.run(key, JSON.stringify(value));
}

function getAllSettings() {
  const out = { ...DEFAULT_SETTINGS };
  for (const key of Object.keys(DEFAULT_SETTINGS)) out[key] = getSetting(key);
  return out;
}

function seedSettings() {
  for (const [key, value] of Object.entries(DEFAULT_SETTINGS)) {
    if (!stmts.getSetting.get(key)) stmts.setSetting.run(key, JSON.stringify(value));
  }
}

// --- Migración desde data/api-keys.json (claves en texto plano) ---
function migrateLegacyKeys() {
  if (getSetting('migrated_api_keys', false)) return;
  let legacy = [];
  try { legacy = JSON.parse(fs.readFileSync(LEGACY_KEYS_FILE, 'utf8')); } catch { /* no hay archivo */ }

  db.exec('BEGIN');
  try {
    for (const k of legacy) {
      if (!k.key) continue;
      try {
        stmts.insertKey.run(
          k.id || crypto.randomUUID(),
          k.name || 'sin nombre',
          sha256(k.key),
          k.key.slice(0, 11),
          '["chat"]',
          null, null,
          k.active === false ? 0 : 1,
          k.createdAt || new Date().toISOString(),
          null,
        );
      } catch { /* duplicado: ya migrada */ }
    }
    stmts.setSetting.run('migrated_api_keys', 'true');
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  if (legacy.length) {
    try { fs.renameSync(LEGACY_KEYS_FILE, LEGACY_KEYS_FILE + '.migrated-bak'); } catch {}
    console.log(`[DB] Migradas ${legacy.length} API keys a SQLite (hasheadas). Backup: api-keys.json.migrated-bak`);
  }
}

// --- API Keys ---
function findKeyByToken(token) {
  return stmts.findKeyByHash.get(sha256(token));
}

function listApiKeys() {
  return stmts.listKeys.all();
}

function createApiKey({ name, scopes, rateLimitRequests, rateLimitWindow, expiresAt }) {
  const id = crypto.randomUUID();
  const key = 'gw_' + crypto.randomBytes(24).toString('hex');
  stmts.insertKey.run(
    id, name, sha256(key), key.slice(0, 11),
    JSON.stringify(scopes || ['chat']),
    rateLimitRequests || null, rateLimitWindow || null,
    1, new Date().toISOString(), expiresAt || null,
  );
  return { id, key, name }; // key en claro SOLO aquí, una única vez
}

function deleteApiKey(id) {
  return stmts.deleteKey.run(id).changes > 0;
}

function setApiKeyActive(id, active) {
  return stmts.updateKeyActive.run(active ? 1 : 0, id).changes > 0;
}

function updateApiKeyLimits(id, { rateLimitRequests, rateLimitWindow, expiresAt }) {
  return stmts.updateKeyLimits.run(rateLimitRequests || null, rateLimitWindow || null, expiresAt || null, id).changes > 0;
}

function getKeyUsage(id) {
  return stmts.keyUsage.get(id);
}

// last_used_at con throttle: máx. 1 escritura por key por minuto.
const lastUsedWritten = new Map();
function noteKeyUsed(id) {
  const now = Date.now();
  if (now - (lastUsedWritten.get(id) || 0) < 60_000) return;
  lastUsedWritten.set(id, now);
  try { stmts.touchLastUsed.run(id); } catch { /* no crítico */ }
}

// --- Audit log ---
function insertRequest(r) {
  try {
    stmts.insertRequest.run(
      r.apiKeyId || null, r.ip || null, r.model || null, r.provider || null,
      r.status ?? null, r.latencyMs ?? null,
      r.tokensIn ?? null, r.tokensOut ?? null,
      r.promptHash || null, r.flagged || null, r.error || null,
    );
  } catch (err) {
    console.error('[DB] Error escribiendo audit log:', err.message);
  }
}

// --- Retención ---
function purgeOldRequests() {
  const days = getSetting('retention_days', 30);
  let total = 0, n;
  do {
    n = stmts.purgeChunk.run(`-${days} days`).changes;
    total += n;
  } while (n === 5000);
  if (total) console.log(`[DB] Retención: eliminadas ${total} filas de requests (> ${days} días)`);
  try { db.exec('PRAGMA optimize'); } catch {}
  return total;
}

// --- Métricas (agregados para el dashboard; solo en rutas admin) ---
function getMetrics(hours = 24) {
  const since = `-${Math.max(1, Math.min(720, hours))} hours`;
  const kpis = db.prepare(`
    SELECT COUNT(*) AS total,
           SUM(CASE WHEN status >= 400 OR status = 0 THEN 1 ELSE 0 END) AS errors,
           SUM(COALESCE(tokens_input,0))  AS tokens_in,
           SUM(COALESCE(tokens_output,0)) AS tokens_out,
           SUM(CASE WHEN flagged IS NOT NULL THEN 1 ELSE 0 END) AS flagged
    FROM requests WHERE created_at >= datetime('now', ?)
  `).get(since);

  // Percentiles de latencia (aproximados, sobre la ventana)
  const lats = db.prepare(`
    SELECT latency_ms FROM requests
    WHERE created_at >= datetime('now', ?) AND latency_ms IS NOT NULL
    ORDER BY latency_ms
  `).all(since).map(r => r.latency_ms);
  const pct = p => lats.length ? lats[Math.min(lats.length - 1, Math.floor(lats.length * p))] : null;

  const byProvider = db.prepare(`
    SELECT COALESCE(provider,'desconocido') AS provider,
           COUNT(*) AS total,
           SUM(CASE WHEN status >= 400 OR status = 0 THEN 1 ELSE 0 END) AS errors,
           AVG(latency_ms) AS avg_latency,
           SUM(COALESCE(tokens_input,0)) + SUM(COALESCE(tokens_output,0)) AS tokens
    FROM requests WHERE created_at >= datetime('now', ?)
    GROUP BY provider ORDER BY total DESC
  `).all(since);

  const byStatus = db.prepare(`
    SELECT status, COUNT(*) AS total FROM requests
    WHERE created_at >= datetime('now', ?) GROUP BY status ORDER BY total DESC
  `).all(since);

  // Serie temporal por hora (para el gráfico de línea)
  const series = db.prepare(`
    SELECT strftime('%Y-%m-%dT%H:00:00Z', created_at) AS bucket,
           COUNT(*) AS total,
           SUM(CASE WHEN status >= 400 OR status = 0 THEN 1 ELSE 0 END) AS errors
    FROM requests WHERE created_at >= datetime('now', ?)
    GROUP BY bucket ORDER BY bucket
  `).all(since);

  const recent = db.prepare(`
    SELECT r.id, r.created_at, r.ip, r.model, r.provider, r.status, r.latency_ms,
           r.tokens_input, r.tokens_output, r.flagged, r.error, k.name AS key_name
    FROM requests r LEFT JOIN api_keys k ON k.id = r.api_key_id
    ORDER BY r.id DESC LIMIT 50
  `).all();

  return {
    kpis: { ...kpis, p50: pct(0.5), p95: pct(0.95), p99: pct(0.99) },
    byProvider, byStatus, series, recent,
  };
}

module.exports = {
  initDb, sha256,
  getSetting, setSetting, getAllSettings, DEFAULT_SETTINGS,
  findKeyByToken, listApiKeys, createApiKey, deleteApiKey,
  setApiKeyActive, updateApiKeyLimits, getKeyUsage, noteKeyUsed,
  insertRequest, purgeOldRequests, getMetrics,
};
