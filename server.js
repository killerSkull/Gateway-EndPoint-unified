require('dotenv').config();
const https = require('https');
const http = require('http');
const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const dbLayer = require('./db');

const app = express();

// --- Configuration ---
const LM_STUDIO_HOST = process.env.LM_STUDIO_HOST || 'http://localhost';
const LM_STUDIO_PORT = process.env.LM_STUDIO_PORT || 1234;
const HTTPS_PORT = process.env.HTTPS_PORT || 443;
const HTTPS_HOST = process.env.HTTPS_HOST || '0.0.0.0';
const LM_STUDIO_URL = `${LM_STUDIO_HOST}:${LM_STUDIO_PORT}`;

const LLAMACPP_HOST = process.env.LLAMACPP_HOST || '';
const LLAMACPP_PORT = process.env.LLAMACPP_PORT || 8080;
const LLAMACPP_URL = LLAMACPP_HOST ? `${LLAMACPP_HOST}:${LLAMACPP_PORT}` : null;

// Token de administración: protege la gestión (endpoints/keys) y habilita el
// Web UI. Es obligatorio porque el gateway se expone a internet; sin él no se
// arranca para evitar dejar la API abierta por accidente.
const ADMIN_TOKEN = process.env.ADMIN_TOKEN;
if (!ADMIN_TOKEN) {
  console.error('ERROR: Falta ADMIN_TOKEN en el entorno (.env).');
  console.error('Genera uno con: openssl rand -hex 32');
  process.exit(1);
}

// --- Endpoints, API Keys & PIN Storage ---
const DATA_DIR = path.join(__dirname, 'data');
const ENDPOINTS_FILE = path.join(DATA_DIR, 'endpoints.json');
const PIN_FILE = path.join(DATA_DIR, 'pin.json');

if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

function loadJSON(file, fallback) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); }
  catch { return fallback; }
}

function saveJSON(file, data) {
  fs.writeFileSync(file, JSON.stringify(data, null, 2));
}

let endpoints = loadJSON(ENDPOINTS_FILE, []);
let pinData = loadPIN();

// SQLite: API keys (hasheadas), audit log y settings. Migra api-keys.json al
// primer arranque (las claves gw_ existentes siguen funcionando via hash).
dbLayer.initDb();
// Settings cacheados en memoria; se refrescan al guardarlos desde el panel.
let settings = dbLayer.getAllSettings();
function refreshSettings() { settings = dbLayer.getAllSettings(); }

// El límite de body se fija al crear el middleware (cambiarlo requiere reiniciar).
const DEFAULT_BODY_LIMIT_MB = Number(settings.body_limit_mb) || 10;

// Carga el PIN desde data/pin.json. Devuelve null si no hay PIN seteado.
function loadPIN() {
  const raw = loadJSON(PIN_FILE, null);
  if (raw && raw.hash && raw.salt) return { hash: raw.hash, salt: raw.salt };
  return null;
}

// Guarda el hash y salt del PIN en data/pin.json.
function savePIN(hash, salt) {
  saveJSON(PIN_FILE, { hash, salt });
  pinData = { hash, salt };
}

// Hashea un PIN de 4 dígitos con SHA-256 + salt aleatorio.
function hashPin(pin) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.createHash('sha256').update(salt + pin).digest('hex');
  return { hash, salt };
}

// Verifica si un string de 4 dígitos coincide con el PIN almacenado.
function verifyPin(pin) {
  if (!pinData) return false;
  const hash = crypto.createHash('sha256').update(pinData.salt + pin).digest('hex');
  return safeEqual(hash, pinData.hash);
}

// --- SSL Certificates ---
const certsDir = path.join(__dirname, 'certs');
const keyPath = path.join(certsDir, 'key.pem');
const certPath = path.join(certsDir, 'cert.pem');

if (!fs.existsSync(keyPath) || !fs.existsSync(certPath)) {
  console.error('ERROR: No se encontraron los certificados SSL.');
  console.error('Ejecuta: npm run generate-certs');
  process.exit(1);
}

const sslOptions = {
  key: fs.readFileSync(keyPath),
  cert: fs.readFileSync(certPath),
};

// ============================================================
//  RATE LIMITING (sliding window en memoria; single-node)
// ============================================================

function makeLimiter() {
  const buckets = new Map(); // clave -> array de timestamps (acotado a `limit`)
  return {
    hit(key, limit, windowMs) {
      const now = Date.now(), cutoff = now - windowMs;
      let arr = buckets.get(key);
      if (!arr) buckets.set(key, arr = []);
      while (arr.length && arr[0] <= cutoff) arr.shift();
      if (arr.length >= limit) {
        return { ok: false, retryAfter: Math.ceil((arr[0] + windowMs - now) / 1000) };
      }
      arr.push(now);
      return { ok: true };
    },
    sweep(maxAgeMs) {
      const cutoff = Date.now() - maxAgeMs;
      for (const [k, arr] of buckets) {
        if (!arr.length || arr[arr.length - 1] <= cutoff) buckets.delete(k);
      }
    },
    size() { return buckets.size; },
  };
}

const ipLimiter = makeLimiter();
const keyLimiter = makeLimiter();
const providerLimiter = makeLimiter();

// Limpieza periódica de buckets viejos + intentos de login caducados.
setInterval(() => {
  ipLimiter.sweep(10 * 60 * 1000);
  keyLimiter.sweep(10 * 60 * 1000);
  providerLimiter.sweep(10 * 60 * 1000);
  const now = Date.now();
  for (const [ip, a] of loginAttempts) {
    if ((a.lockedUntil || 0) < now && now - a.firstFailAt > LOGIN_WINDOW_MS) loginAttempts.delete(ip);
  }
}, 10 * 60 * 1000).unref();

function reply429(res, retryAfter) {
  return res.status(429).set('Retry-After', String(retryAfter))
    .json({ error: `Demasiadas solicitudes. Intenta de nuevo en ${retryAfter} segundos.` });
}

// Por key: middleware para rutas de inferencia, corre DESPUÉS de requireApiKey.
function keyRateLimit(req, res, next) {
  const def = settings.rate_limit_default || { requests: 60, window: 60 };
  let id, limit, windowS;
  if (req.gatewayKey) {
    id = req.gatewayKey.id;
    limit = req.gatewayKey.rate_limit_requests || def.requests;
    windowS = req.gatewayKey.rate_limit_window || def.window;
  } else {
    // Peticiones de admin (panel): límite generoso propio.
    const adm = settings.admin_rate_limit || { requests: 600, window: 60 };
    id = 'admin'; limit = adm.requests; windowS = adm.window;
  }
  const r = keyLimiter.hit(id, limit, windowS * 1000);
  if (!r.ok) return reply429(res, r.retryAfter);
  next();
}

// Por proveedor: se invoca dentro de los handlers tras resolver el destino.
function checkProviderLimit(name) {
  const conf = (settings.provider_rate_limits || {})[name];
  if (!conf || !conf.requests) return;
  const r = providerLimiter.hit(name, conf.requests, (conf.window || 60) * 1000);
  if (!r.ok) {
    const e = new Error(`Límite de peticiones del proveedor "${name}" alcanzado. Reintenta en ${r.retryAfter}s.`);
    e.status = 429; e.retryAfter = r.retryAfter;
    throw e;
  }
}

// ============================================================
//  MIDDLEWARE GLOBAL (el orden importa)
// ============================================================

app.disable('x-powered-by');

// 1. Headers de seguridad (el TLS público lo termina Cloudflare; HSTS aplica al dominio)
app.use((req, res, next) => {
  res.set({
    'Strict-Transport-Security': 'max-age=15552000',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
  });
  next();
});

// 2. CORS (auth por bearer token, sin cookies: origin * es seguro aquí)
app.use(cors({
  origin: '*',
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'X-API-Key', 'x-api-key'],
}));

// 3. Rate limit por IP (antes de parsear body: rechaza abuso barato)
app.use((req, res, next) => {
  if (!req.path.startsWith('/v1') && !req.path.startsWith('/api/')) return next();
  const conf = settings.ip_rate_limit || { requests: 300, window: 60 };
  // Cota dura de memoria ante floods con IPs falseadas.
  if (ipLimiter.size() > 20000) ipLimiter.sweep(60 * 1000);
  const r = ipLimiter.hit(req.ip || 'unknown', conf.requests, (conf.window || 60) * 1000);
  if (!r.ok) return reply429(res, r.retryAfter);
  next();
});

// 4. Modo mantenimiento: corta inferencia, deja el panel accesible para desactivarlo
app.use((req, res, next) => {
  if (!settings.maintenance_mode) return next();
  const inference = req.path.startsWith('/v1') || req.path.startsWith('/api/v1')
    || req.path.startsWith('/api/gateway/chat') || req.path.startsWith('/api/gateway/route');
  if (inference) return res.status(503).json({ error: 'Gateway en modo mantenimiento' });
  next();
});

// 5. Body parsing por prefijo (el 50mb global anterior era un vector de DoS)
const jsonInfer = express.json({ limit: `${DEFAULT_BODY_LIMIT_MB}mb` });
const jsonPanel = express.json({ limit: '100kb' });
app.use(['/api/gateway/chat', '/api/gateway/route'], jsonInfer);
app.use('/api/gateway', jsonPanel);
app.use(['/v1', '/api/v1'], jsonInfer);

// 6. Static Files
app.use(express.static(path.join(__dirname, 'public')));

// 7. Contexto de auditoría en rutas de inferencia: una única pieza crea y
// finaliza la fila del audit log en 'close' (cubre éxito, error y abort).
app.use(['/v1', '/api/v1', '/api/gateway/chat', '/api/gateway/route'], (req, res, next) => {
  const a = res.locals.audit = {
    start: Date.now(),
    ip: req.ip,
    apiKeyId: null,       // lo rellena requireApiKey
    model: null,
    provider: null,       // lo rellenan los handlers tras resolver destino
    usage: null,          // { prompt_tokens, completion_tokens }
    promptHash: null,
    flagged: null,
    error: null,
    done: false,
  };
  if (req.body && Array.isArray(req.body.messages)) {
    a.model = req.body.model || null;
    a.promptHash = crypto.createHash('sha256').update(JSON.stringify(req.body.messages)).digest('hex');
  }
  res.on('close', () => {
    if (a.done) return;
    a.done = true;
    const aborted = !res.writableFinished;
    dbLayer.insertRequest({
      apiKeyId: a.apiKeyId,
      ip: a.ip,
      model: a.model,
      provider: a.provider,
      status: res.headersSent ? res.statusCode : 0,
      latencyMs: Date.now() - a.start,
      tokensIn: a.usage?.prompt_tokens ?? null,
      tokensOut: a.usage?.completion_tokens ?? null,
      promptHash: a.promptHash,
      flagged: a.flagged,
      error: a.error || (aborted ? 'client_abort' : null),
    });
  });
  next();
});

// --- Request Logging ---
app.use((req, res, next) => {
  const start = Date.now();
  res.on('finish', () => {
    const duration = Date.now() - start;
    const log = `${new Date().toISOString()} ${req.method} ${req.originalUrl} -> ${res.statusCode} (${duration}ms)`;
    console.log(log);
  });
  next();
});

// ============================================================
//  MANAGEMENT API
// ============================================================

// --- Health Check (público y mínimo: no filtra info interna) ---
app.get('/health', (req, res) => {
  res.json({ status: 'ok' });
});

// --- Auth endpoints (públicos, para el login del panel web) ---

// Indica si ya hay un PIN configurado, para que el frontend sepa qué mostrar.
app.get('/api/gateway/auth-status', (req, res) => {
  res.json({ pinSet: !!pinData });
});

// Login: acepta el ADMIN_TOKEN o el PIN (si está configurado).
// Devuelve un token de SESIÓN efímero (nunca el ADMIN_TOKEN) y aplica
// bloqueo temporal por IP tras varios intentos fallidos.
app.post('/api/gateway/auth/login', (req, res) => {
  const ip = req.ip;
  const lockedFor = loginLocked(ip);
  if (lockedFor) {
    return res.status(429).set('Retry-After', String(lockedFor))
      .json({ error: `Demasiados intentos fallidos. Espera ${lockedFor} segundos.` });
  }

  const { credential } = req.body || {};
  if (!credential) return res.status(400).json({ error: 'Falta credential' });

  // El ADMIN_TOKEN siempre funciona como llave maestra.
  if (safeEqual(credential, ADMIN_TOKEN) || (pinData && verifyPin(credential))) {
    noteLoginSuccess(ip);
    return res.json({ authenticated: true, token: createSession(), pinSet: !!pinData });
  }

  noteLoginFail(ip);
  res.status(401).json({ error: 'Credencial inválida' });
});

app.post('/api/gateway/auth/logout', (req, res) => {
  sessions.delete(extractToken(req));
  res.json({ ok: true });
});

// Setea (o cambia) el PIN. Requiere el ADMIN_TOKEN o una sesión válida.
app.post('/api/gateway/auth/set-pin', (req, res) => {
  const ip = req.ip;
  const lockedFor = loginLocked(ip);
  if (lockedFor) {
    return res.status(429).set('Retry-After', String(lockedFor))
      .json({ error: `Demasiados intentos fallidos. Espera ${lockedFor} segundos.` });
  }

  const { credential, pin } = req.body || {};
  if (!credential || !pin) return res.status(400).json({ error: 'Falta credential o pin' });
  if (!isAdminToken(credential)) {
    noteLoginFail(ip);
    return res.status(401).json({ error: 'Credencial de admin inválida' });
  }
  if (!/^\d{4}$/.test(pin)) return res.status(400).json({ error: 'El PIN debe tener exactamente 4 dígitos' });

  const h = hashPin(pin);
  savePIN(h.hash, h.salt);
  res.json({ ok: true });
});

// --- Status detallado (solo admin: usado por el Web UI) ---
app.get('/api/gateway/status', requireAdmin, async (req, res) => {
  let lmStudioOnline = false;
  const lmEnabled = settings.lm_studio_enabled !== false;
  if (lmEnabled) {
    try {
      await fetchJSON(`${LM_STUDIO_URL}/v1/models`);
      lmStudioOnline = true;
    } catch {}
  }
  let llamacppOnline = false;
  const cppEnabled = LLAMACPP_URL && settings.llamacpp_enabled !== false;
  if (cppEnabled) {
    try {
      await fetchJSON(`${LLAMACPP_URL}/v1/models`);
      llamacppOnline = true;
    } catch {}
  }
  res.json({
    status: 'ok',
    proxy: 'LM Studio / llama.cpp API Gateway',
    backend: LM_STUDIO_URL,
    lmStudioOnline,
    lmStudioEnabled: lmEnabled,
    llamacppEnabled: cppEnabled,
    llamacppOnline,
    llamacppUrl: LLAMACPP_URL,
    endpoints: endpoints.length,
    apiKeys: dbLayer.listApiKeys().length,
    timestamp: new Date().toISOString(),
  });
});

// --- Endpoints CRUD ---

// La apiKey del proveedor nunca sale del servidor: solo se indica si existe.
function resolveLogo(name) {
  const key = (name || '').toLowerCase();
  if (key.includes('deepseek')) return 'deepseek.svg';
  if (key.includes('anthropic') || key.includes('claude')) return 'anthropic.svg';
  if (key.includes('openai') || key.includes('open ai') || key.includes('gpt') || key.includes('chatgpt')) return 'openai.svg';
  if (key.includes('ollama')) return 'ollama.svg';
  return '';
}

function publicEndpoint(ep) {
  const { apiKey, ...rest } = ep;
  const out = { ...rest, hasKey: !!apiKey };
  if (!out.logo) out.logo = resolveLogo(out.name);
  return out;
}

app.get('/api/gateway/endpoints', requireAdmin, (req, res) => {
  res.json(endpoints.map(publicEndpoint));
});

app.post('/api/gateway/endpoints', requireAdmin, (req, res) => {
  const { name, format, url, apiKey, defaultModel, active, fallbackOrder, timeoutMs, maxTokens, logo } = req.body;
  if (!name || !url) return res.status(400).json({ error: 'name y url son requeridos' });
  const ep = {
    id: crypto.randomUUID(),
    name,
    format: format || 'openai',
    url: url.replace(/\/+$/, ''),
    apiKey: apiKey || '',
    defaultModel: defaultModel || '',
    active: active !== false,
    fallbackOrder: Number.isInteger(fallbackOrder) ? fallbackOrder : 0,
    timeoutMs: Number.isInteger(timeoutMs) ? timeoutMs : null,
    maxTokens: Number.isInteger(maxTokens) ? maxTokens : null,
    logo: logo || '',
    createdAt: new Date().toISOString(),
  };
  endpoints.push(ep);
  saveJSON(ENDPOINTS_FILE, endpoints);
  invalidateCatalog();
  res.status(201).json(publicEndpoint(ep));
});

// Solo campos permitidos (el Object.assign anterior permitía inyectar propiedades arbitrarias).
const ENDPOINT_EDITABLE = ['name', 'format', 'url', 'apiKey', 'defaultModel', 'active', 'fallbackOrder', 'timeoutMs', 'maxTokens', 'icon', 'color', 'logo'];

app.put('/api/gateway/endpoints/:id', requireAdmin, (req, res) => {
  const ep = endpoints.find(e => e.id === req.params.id);
  if (!ep) return res.status(404).json({ error: 'Endpoint no encontrado' });
  for (const field of ENDPOINT_EDITABLE) {
    if (req.body[field] !== undefined) ep[field] = req.body[field];
  }
  if (typeof ep.url === 'string') ep.url = ep.url.replace(/\/+$/, '');
  saveJSON(ENDPOINTS_FILE, endpoints);
  invalidateCatalog();
  res.json(publicEndpoint(ep));
});

app.delete('/api/gateway/endpoints/:id', requireAdmin, (req, res) => {
  endpoints = endpoints.filter(e => e.id !== req.params.id);
  saveJSON(ENDPOINTS_FILE, endpoints);
  invalidateCatalog();
  res.json({ ok: true });
});

// --- API Keys CRUD (SQLite; las claves se guardan hasheadas) ---
app.get('/api/gateway/keys', requireAdmin, (req, res) => {
  const rows = dbLayer.listApiKeys().map(k => ({
    id: k.id,
    name: k.name,
    key: k.key_prefix + '...', // solo prefijo: la clave completa no se puede recuperar
    active: !!k.is_active,
    createdAt: k.created_at,
    expiresAt: k.expires_at,
    lastUsedAt: k.last_used_at,
    rateLimitRequests: k.rate_limit_requests,
    rateLimitWindow: k.rate_limit_window,
  }));
  res.json(rows);
});

app.post('/api/gateway/keys', requireAdmin, (req, res) => {
  const { name, rateLimitRequests, rateLimitWindow, expiresAt } = req.body || {};
  if (!name) return res.status(400).json({ error: 'name es requerido' });
  const created = dbLayer.createApiKey({ name, rateLimitRequests, rateLimitWindow, expiresAt });
  res.status(201).json({
    ...created,
    warning: 'Guarda esta clave ahora; no se volverá a mostrar.',
  });
});

// Uso de una key (agregados del audit log, últimos 30 días)
app.get('/api/gateway/keys/:id/usage', requireAdmin, (req, res) => {
  res.json(dbLayer.getKeyUsage(req.params.id) || {});
});

app.put('/api/gateway/keys/:id', requireAdmin, (req, res) => {
  const { active, rateLimitRequests, rateLimitWindow, expiresAt } = req.body || {};
  let ok = false;
  if (active !== undefined) ok = dbLayer.setApiKeyActive(req.params.id, !!active) || ok;
  if (rateLimitRequests !== undefined || rateLimitWindow !== undefined || expiresAt !== undefined) {
    ok = dbLayer.updateApiKeyLimits(req.params.id, { rateLimitRequests, rateLimitWindow, expiresAt }) || ok;
  }
  if (!ok) return res.status(404).json({ error: 'Key no encontrada o sin cambios' });
  res.json({ ok: true });
});

app.delete('/api/gateway/keys/:id', requireAdmin, (req, res) => {
  if (!dbLayer.deleteApiKey(req.params.id)) return res.status(404).json({ error: 'Key no encontrada' });
  res.json({ ok: true });
});

// --- Settings ---

app.get('/api/gateway/settings', requireAdmin, (req, res) => {
  res.json(settings);
});

app.put('/api/gateway/settings', requireAdmin, (req, res) => {
  const allowed = ['lm_studio_enabled', 'llamacpp_enabled'];
  for (const key of allowed) {
    if (req.body[key] !== undefined) {
      dbLayer.setSetting(key, !!req.body[key]);
    }
  }
  refreshSettings();
  res.json(settings);
});

// --- Auth helpers & middlewares ---

// Extrae el token de "Authorization: Bearer <t>" o de "x-api-key".
function extractToken(req) {
  const raw = req.headers['authorization'] || req.headers['x-api-key'] || '';
  return raw.replace(/^Bearer\s+/i, '').trim();
}

// Comparación en tiempo constante para evitar timing attacks sobre el token.
function safeEqual(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

// --- Sesiones de admin (el login ya no devuelve el ADMIN_TOKEN al navegador) ---
const sessions = new Map(); // token -> { expiresAt }
const SESSION_TTL = 12 * 3600 * 1000;

function createSession() {
  const t = 'sess_' + crypto.randomBytes(32).toString('hex');
  sessions.set(t, { expiresAt: Date.now() + SESSION_TTL });
  if (sessions.size > 100) sessions.delete(sessions.keys().next().value); // evita crecimiento sin límite
  return t;
}

function isValidSession(token) {
  const s = sessions.get(token);
  if (!s) return false;
  if (s.expiresAt < Date.now()) { sessions.delete(token); return false; }
  s.expiresAt = Date.now() + SESSION_TTL; // TTL deslizante
  return true;
}

function isAdminToken(token) {
  return !!token && (safeEqual(token, ADMIN_TOKEN) || isValidSession(token));
}

// Solo admin: gestión de endpoints/keys, métricas, settings.
function requireAdmin(req, res, next) {
  if (isAdminToken(extractToken(req))) return next();
  return res.status(401).json({ error: 'No autorizado' });
}

// Inferencia: acepta el ADMIN_TOKEN/sesión o una gw_ key activa (lookup por hash).
function requireApiKey(req, res, next) {
  const token = extractToken(req);
  if (isAdminToken(token)) {
    req.gatewayKey = null; // admin
    if (res.locals.audit) res.locals.audit.apiKeyId = null;
    return next();
  }
  const row = token ? dbLayer.findKeyByToken(token) : null;
  if (!row) {
    return res.status(401).json({ error: 'API key requerida o inválida' });
  }
  if (row.expires_at && new Date(row.expires_at) < new Date()) {
    return res.status(401).json({ error: 'API key expirada' });
  }
  dbLayer.noteKeyUsed(row.id);
  req.gatewayKey = row;
  if (res.locals.audit) res.locals.audit.apiKeyId = row.id;
  next();
}

// --- Anti fuerza bruta en el login (imprescindible con PIN de 4 dígitos) ---
const loginAttempts = new Map(); // ip -> { fails, firstFailAt, lockedUntil }
const LOGIN_MAX_FAILS = 5;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;

function loginLocked(ip) {
  const a = loginAttempts.get(ip);
  if (!a || !a.lockedUntil) return 0;
  const left = a.lockedUntil - Date.now();
  return left > 0 ? Math.ceil(left / 1000) : 0;
}

function noteLoginFail(ip) {
  const now = Date.now();
  let a = loginAttempts.get(ip);
  if (!a || now - a.firstFailAt > LOGIN_WINDOW_MS) a = { fails: 0, firstFailAt: now, lockedUntil: 0 };
  a.fails++;
  if (a.fails >= LOGIN_MAX_FAILS) {
    // Exponencial con tope de 2h: resiste fuerza bruta paciente del PIN.
    const factor = Math.min(Math.pow(2, a.fails - LOGIN_MAX_FAILS), 8);
    a.lockedUntil = now + Math.min(15 * 60 * 1000 * factor, 2 * 3600 * 1000);
  }
  loginAttempts.set(ip, a);
}

function noteLoginSuccess(ip) { loginAttempts.delete(ip); }

// ============================================================
//  VALIDACIÓN DE REQUESTS + PROTECCIÓN DE PROMPTS
// ============================================================

const VALID_ROLES = ['system', 'user', 'assistant', 'tool'];

// Valida el body de un chat/completions (hecho a mano: sin dependencias).
// Devuelve un mensaje de error o null si es válido. role:system se PERMITE
// (los clientes propios como Warp lo usan legítimamente).
function validateChatRequest(body) {
  if (!body || typeof body !== 'object') return 'Body JSON requerido';
  if (body.model !== undefined && typeof body.model !== 'string') return 'model debe ser string';
  if (!Array.isArray(body.messages) || body.messages.length === 0) {
    return 'messages debe ser un array con al menos un mensaje';
  }
  if (body.messages.length > 500) return 'Demasiados mensajes (máx. 500)';
  for (const m of body.messages) {
    if (!m || typeof m !== 'object') return 'Cada mensaje debe ser un objeto {role, content}';
    if (!VALID_ROLES.includes(m.role)) return `role inválido: ${JSON.stringify(m.role)}`;
    const isString = typeof m.content === 'string';
    const isParts = Array.isArray(m.content); // formato multimodal OpenAI
    if (m.content !== null && !isString && !isParts) {
      m.content = String(m.content);
    }
    if (typeof m.content === 'string' && m.content.length > 2_000_000) return 'content demasiado largo (máx. 2M caracteres)';
  }
  if (body.temperature !== undefined && (typeof body.temperature !== 'number' || body.temperature < 0 || body.temperature > 2)) {
    return 'temperature debe ser un número entre 0 y 2';
  }
  if (body.max_tokens !== undefined && (!Number.isInteger(body.max_tokens) || body.max_tokens <= 0 || body.max_tokens > 524288)) {
    return 'max_tokens debe ser un entero entre 1 y 524288';
  }
  if (body.stream !== undefined && typeof body.stream !== 'boolean') return 'stream debe ser boolean';
  return null;
}

// Patrones de jailbreak conocidos. Acción configurable en settings:
// 'log' (registra en audit, deja pasar) o 'block' (403).
const JAILBREAK_PATTERNS = [
  /ignore\s+(all\s+)?(previous|prior)\s+instructions/i,
  /disregard\s+(all\s+)?(previous|prior)\s+instructions/i,
  /ignora\s+(todas\s+)?las\s+instrucciones\s+(anteriores|previas)/i,
  /do\s+anything\s+now/i,
  /\bDAN\s+mode\b/i,
  /you\s+are\s+now\s+(unrestricted|unfiltered|jailbroken)/i,
  /pretend\s+you\s+have\s+no\s+(restrictions|guidelines|rules)/i,
  /\[?system\s*prompt\s*override\]?/i,
];

function detectJailbreak(messages) {
  const text = (messages || [])
    .map(m => (typeof m.content === 'string' ? m.content : JSON.stringify(m.content)))
    .join('\n');
  for (const pattern of JAILBREAK_PATTERNS) {
    if (pattern.test(text)) return pattern.source.slice(0, 60);
  }
  return null;
}

// Aplica validación + detección a un request de chat. Devuelve un error
// {status, message} para responder, o null para continuar.
function inspectChatRequest(req, res) {
  const invalid = validateChatRequest(req.body);
  if (invalid) return { status: 400, message: invalid };

  if (settings.jailbreak_enabled) {
    const hit = detectJailbreak(req.body.messages);
    if (hit) {
      if (res.locals.audit) res.locals.audit.flagged = `jailbreak:${hit}`;
      if (settings.jailbreak_action === 'block') {
        return { status: 403, message: 'Contenido bloqueado por política de seguridad' };
      }
      console.warn(`[SEC] Posible jailbreak detectado (${hit}) — registrado, no bloqueado`);
    }
  }
  return null;
}

// ============================================================
//  SMART PROXY - Routes to third-party endpoints
// ============================================================

// Forward requests to a specific endpoint by ID
// POST /api/gateway/route/:endpointId/*
app.post('/api/gateway/route/:endpointId/*', requireApiKey, keyRateLimit, async (req, res) => {
  const ep = endpoints.find(e => e.id === req.params.endpointId);
  if (!ep) return res.status(404).json({ error: 'Endpoint no encontrado' });
  if (!ep.active) return res.status(503).json({ error: 'Endpoint desactivado' });

  const subPath = req.params[0] || '';
  try {
    checkProviderLimit(ep.name);
    if (res.locals.audit) res.locals.audit.provider = ep.name;
    const result = await proxyToExternal(ep, `/${subPath}`, req.body, req.headers);
    res.json(result);
  } catch (err) {
    if (res.locals.audit) res.locals.audit.error = err.message;
    if (err.retryAfter) res.set('Retry-After', String(err.retryAfter));
    res.status(err.status || 502).json({ error: err.message });
  }
});

// Chat completions compatible endpoint - routes to any configured provider
// POST /api/gateway/chat/:endpointId
app.post('/api/gateway/chat/:endpointId', requireApiKey, keyRateLimit, async (req, res) => {
  const ep = endpoints.find(e => e.id === req.params.endpointId);
  if (!ep) return res.status(404).json({ error: 'Endpoint no encontrado' });
  if (!ep.active) return res.status(503).json({ error: 'Endpoint desactivado' });

  const problem = inspectChatRequest(req, res);
  if (problem) return res.status(problem.status).json({ error: problem.message });

  try {
    checkProviderLimit(ep.name);
    if (res.locals.audit) res.locals.audit.provider = ep.name;
    await forwardChatToEndpoint(ep, req.body || {}, res);
  } catch (err) {
    if (res.locals.audit) res.locals.audit.error = err.message;
    if (res.headersSent) return res.end();
    if (err.retryAfter) res.set('Retry-After', String(err.retryAfter));
    res.status(err.status || 502).json({ error: err.message });
  }
});

// ============================================================
//  DEFAULT PROXY - LM Studio endpoints (backward compat)
// ============================================================

// GET /api/v1/models -> modelos agregados de LM Studio + llama.cpp
app.get('/api/v1/models', requireApiKey, keyRateLimit, async (req, res) => {
  let allModels = [];

  // LM Studio
  if (settings.lm_studio_enabled !== false) {
    try {
      const r = await proxyRequest(`${LM_STUDIO_URL}/v1/models`, 'GET', null, {});
      const arr = r.data || r.models || (Array.isArray(r) ? r : []);
      for (const m of arr) {
        allModels.push({ ...m, provider: 'lmstudio' });
      }
    } catch (err) {
      console.error(`[MODELS] LM Studio error:`, err.message);
    }
  }

  // llama.cpp
  if (LLAMACPP_URL && settings.llamacpp_enabled !== false) {
    try {
      const r = await proxyRequest(`${LLAMACPP_URL}/v1/models`, 'GET', null, {});
      const arr = r.data || r.models || (Array.isArray(r) ? r : []);
      for (const m of arr) {
        const id = m.id || m.key || m.name;
        if (!id) continue;
        allModels.push({
          id,
          key: id,
          display_name: id,
          object: 'model',
          type: 'llm',
          provider: 'llamacpp',
          loaded_instances: [{ id, config: {} }],
        });
      }
    } catch (err) {
      console.error(`[MODELS] llama.cpp error:`, err.message);
    }
  }

  console.log(`[MODELS] Total: ${allModels.length}`);
  res.json({ data: allModels });
});

// /api/v1/* -> LM Studio native API
app.all('/api/v1/*', requireApiKey, keyRateLimit, async (req, res) => {
  if (settings.lm_studio_enabled === false) {
    return res.status(503).json({ error: 'LM Studio desactivado en configuración' });
  }
  const targetUrl = `${LM_STUDIO_URL}${req.originalUrl}`;
  try {
    if (req.body && req.body.stream) {
      await proxyStream(targetUrl, req.method, req.body, { 'Content-Type': 'application/json' }, res);
      return;
    }
    const result = await proxyRequest(targetUrl, req.method, req.body, {
      'Content-Type': 'application/json',
    });
    console.log(`[LM] ${req.method} ${req.originalUrl} -> response keys:`, Object.keys(result));
    res.json(result);
  } catch (err) {
    console.error(`[LM] ${req.method} ${req.originalUrl} -> ERROR:`, err.message);
    if (res.headersSent) return res.end();
    res.status(err.status || 502).json({
      error: 'Backend no disponible',
      message: `No se pudo conectar a LM Studio en ${LM_STUDIO_URL}`,
      details: err.message,
    });
  }
});

// --- API unificada OpenAI: agrega LM Studio + endpoints de terceros ---

// Lista unificada de modelos de todos los proveedores activos.
app.get('/v1/models', requireApiKey, keyRateLimit, async (req, res) => {
  try {
    const cat = await getCatalog();
    res.json({
      object: 'list',
      data: cat.data.map(m => ({ id: m.id, object: 'model', owned_by: m.owned_by })),
    });
  } catch (err) {
    res.status(502).json({ error: 'No se pudo construir el catálogo de modelos', details: err.message });
  }
});

// Chat unificado: enruta al proveedor dueño del modelo (o a LM Studio por
// defecto). Si el proveedor falla con error transitorio y otro proveedor
// activo sirve el mismo modelo, hace fallback (solo si aún no se envió nada).
app.post('/v1/chat/completions', requireApiKey, keyRateLimit, async (req, res) => {
  const problem = inspectChatRequest(req, res);
  if (problem) return res.status(problem.status).json({ error: problem.message });

  const body = req.body || {};
  const targets = await resolveModelAll(body.model);
  let lastErr = null;

  for (const target of targets) {
    const providerName = target.kind === 'endpoint' ? target.endpoint.name :
                         target.kind === 'llamacpp' ? 'llamacpp' : 'lmstudio';
    try {
      checkProviderLimit(providerName);
      if (res.locals.audit) {
        res.locals.audit.provider = providerName;
        res.locals.audit.model = target.model || body.model;
      }
      if (target.kind === 'endpoint') {
        await forwardChatToEndpoint(target.endpoint, { ...body, model: target.model }, res);
      } else if (target.kind === 'llamacpp') {
        await forwardChatToLlamaCpp(body, res);
      } else {
        await forwardChatToLMStudio(body, res);
      }
      return; // éxito
    } catch (err) {
      lastErr = err;
      if (res.locals.audit) res.locals.audit.error = err.message;
      // Sin fallback si ya se envió respuesta (stream a medias) o si el error
      // es del cliente (4xx: body inválido, modelo mal, etc.).
      if (res.headersSent) return res.end();
      if (err.status && err.status < 500 && err.status !== 429) break;
      console.warn(`[FALLBACK] ${providerName} falló (${err.message}); probando siguiente proveedor si existe`);
    }
  }

  if (lastErr?.retryAfter) res.set('Retry-After', String(lastErr.retryAfter));
  res.status(lastErr?.status || 502).json({ error: lastErr?.message || 'Sin proveedores disponibles' });
});

// /v1/* -> OpenAI-compatible (also LM Studio)
app.all('/v1/*', requireApiKey, keyRateLimit, async (req, res) => {
  const targetUrl = `${LM_STUDIO_URL}${req.originalUrl}`;
  try {
    if (req.body && req.body.stream) {
      await proxyStream(targetUrl, req.method, req.body, { 'Content-Type': 'application/json' }, res);
      return;
    }
    const result = await proxyRequest(targetUrl, req.method, req.body, {
      'Content-Type': 'application/json',
    });
    res.json(result);
  } catch (err) {
    if (res.headersSent) return res.end();
    res.status(err.status || 502).json({
      error: 'Backend no disponible',
      message: `No se pudo conectar a LM Studio en ${LM_STUDIO_URL}`,
      details: err.message,
    });
  }
});

// --- Root -> Web UI ---
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// ============================================================
//  FORMAT CONVERSION HELPERS
// ============================================================

function convertOpenAIToAnthropic(body) {
  const messages = body.messages || [];
  const systemMsg = messages.find(m => m.role === 'system');
  const chatMessages = messages.filter(m => m.role !== 'system');

  const result = {
    model: body.model,
    max_tokens: body.max_tokens || 4096,
    messages: chatMessages.map(m => ({
      role: m.role,
      content: m.content,
    })),
  };

  if (systemMsg) result.system = systemMsg.content;
  if (body.temperature !== undefined) result.temperature = body.temperature;
  if (body.stream) result.stream = body.stream;

  return result;
}

function convertAnthropicToOpenAI(data, model) {
  const text = data.content?.[0]?.text || '';
  return {
    id: 'msg_' + crypto.randomBytes(12).toString('hex'),
    object: 'chat.completion',
    created: Math.floor(Date.now() / 1000),
    model: model || data.model,
    choices: [{
      index: 0,
      message: { role: 'assistant', content: text },
      finish_reason: data.stop_reason === 'end_turn' ? 'stop' : data.stop_reason,
    }],
    usage: {
      prompt_tokens: data.usage?.input_tokens || 0,
      completion_tokens: data.usage?.output_tokens || 0,
      total_tokens: (data.usage?.input_tokens || 0) + (data.usage?.output_tokens || 0),
    },
  };
}

// ============================================================
//  HTTP REQUEST HELPER
// ============================================================

// Hosts that use self-signed certs (localhost, private LAN ranges, *.local).
// TLS verification is skipped for these so self-signed endpoints work.
function isPrivateHost(hostname) {
  const h = (hostname || '').toLowerCase();
  if (h === 'localhost' || h === '::1' || h.endsWith('.local')) return true;
  if (!h.includes('.')) return true; // bare hostname, no TLD
  if (/^127\./.test(h)) return true;
  if (/^10\./.test(h)) return true;
  if (/^192\.168\./.test(h)) return true;
  if (/^172\.(1[6-9]|2[0-9]|3[0-1])\./.test(h)) return true;
  return false;
}

// Global override: PROXY_INSECURE_TLS=true disables cert checks for ALL targets.
const PROXY_INSECURE_TLS = process.env.PROXY_INSECURE_TLS === 'true';

function proxyRequest(url, method, body, headers = {}, timeoutMs) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(url);
    const isHttps = parsed.protocol === 'https:';
    const transport = isHttps ? https : http;

    const options = {
      hostname: parsed.hostname,
      port: parsed.port || (isHttps ? 443 : 80),
      path: parsed.pathname + parsed.search,
      method: method.toUpperCase(),
      headers: { ...headers },
      timeout: timeoutMs || 120000,
    };

    // Accept self-signed certificates for local/private endpoints (or globally
    // when PROXY_INSECURE_TLS=true). Public endpoints keep full verification.
    if (isHttps && (PROXY_INSECURE_TLS || isPrivateHost(parsed.hostname))) {
      options.rejectUnauthorized = false;
    }

    const req = transport.request(options, (res) => {
      let data = '';
      res.on('data', chunk => data += chunk);
      res.on('end', () => {
        try {
          const json = JSON.parse(data);
          if (res.statusCode >= 400) {
            const err = new Error(json.error?.message || json.error || `HTTP ${res.statusCode}`);
            err.status = res.statusCode;
            return reject(err);
          }
          console.log(`[PROXY] Response from ${url}: status=${res.statusCode}, keys=`, Object.keys(json), json.data ? `data.length=${json.data.length}` : '');
          resolve(json);
        } catch {
          console.error(`[PROXY] Invalid JSON from ${url}:`, data.substring(0, 200));
          reject(new Error(`Invalid JSON response from ${url}`));
        }
      });
    });

    req.on('error', (err) => {
      // Give actionable messages for the most common failures
      const tlsCodes = ['DEPTH_ZERO_SELF_SIGNED_CERT', 'SELF_SIGNED_CERT_IN_CHAIN', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'CERT_HAS_EXPIRED'];
      if (tlsCodes.includes(err.code)) {
        const e = new Error(`Certificado TLS no válido en ${parsed.host} (${err.code}). Si es un servidor local con certificado auto-firmado, usa http:// o define PROXY_INSECURE_TLS=true.`);
        e.status = 502;
        return reject(e);
      }
      if (err.code === 'ECONNREFUSED') {
        const e = new Error(`Conexión rechazada por ${parsed.host}. ¿El servicio está activo y el puerto es correcto?`);
        e.status = 502;
        return reject(e);
      }
      if (err.code === 'ENOTFOUND') {
        const e = new Error(`No se pudo resolver el host ${parsed.host}. Revisa la URL.`);
        e.status = 502;
        return reject(e);
      }
      reject(err);
    });
    req.on('timeout', () => { req.destroy(); reject(new Error('Timeout: el endpoint no respondió a tiempo')); });

    if (body && ['POST', 'PUT', 'PATCH'].includes(method.toUpperCase())) {
      req.write(JSON.stringify(body));
    }

    req.end();
  });
}

// Streaming passthrough: pipes the upstream response (SSE / chunked) straight
// to the client instead of buffering + JSON.parse. Used when stream:true.
// Además "espía" las líneas SSE en busca del objeto usage (último chunk de
// LM Studio/DeepSeek/OpenAI con include_usage) para el audit log, sin
// modificar lo que recibe el cliente.
function proxyStream(url, method, body, headers, clientRes, timeoutMs) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(url);
    const isHttps = parsed.protocol === 'https:';
    const transport = isHttps ? https : http;

    const options = {
      hostname: parsed.hostname,
      port: parsed.port || (isHttps ? 443 : 80),
      path: parsed.pathname + parsed.search,
      method: method.toUpperCase(),
      headers: { ...headers },
      timeout: timeoutMs || 120000,
    };
    if (isHttps && (PROXY_INSECURE_TLS || isPrivateHost(parsed.hostname))) {
      options.rejectUnauthorized = false;
    }

    // Tap de usage: bufferea solo la línea parcial final; filtro barato antes de parsear.
    let lineBuf = '';
    const tapChunk = (chunk) => {
      lineBuf += chunk.toString('utf8');
      let nl;
      while ((nl = lineBuf.indexOf('\n')) >= 0) {
        const line = lineBuf.slice(0, nl).trim();
        lineBuf = lineBuf.slice(nl + 1);
        if (!line.startsWith('data:') || !line.includes('"usage"')) continue;
        try {
          const obj = JSON.parse(line.slice(5).trim());
          if (obj.usage && obj.usage.prompt_tokens != null && clientRes.locals?.audit) {
            clientRes.locals.audit.usage = obj.usage;
          }
        } catch { /* chunk no-JSON: ignorar */ }
      }
      if (lineBuf.length > 65536) lineBuf = lineBuf.slice(-16384); // cota de memoria
    };

    const upstream = transport.request(options, (up) => {
      clientRes.writeHead(up.statusCode, {
        'Content-Type': up.headers['content-type'] || 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache',
        'Connection': 'keep-alive',
      });
      up.on('data', (chunk) => { clientRes.write(chunk); tapChunk(chunk); });
      up.on('end', () => { clientRes.end(); resolve(); });
      up.on('error', (err) => { clientRes.end(); reject(err); });
    });

    upstream.on('error', reject);
    upstream.on('timeout', () => { upstream.destroy(); reject(new Error('Timeout')); });

    // Si el cliente corta, abortamos upstream Y resolvemos la promesa
    // (antes quedaba colgada para siempre: fuga lenta de memoria).
    clientRes.on('close', () => { upstream.destroy(); resolve(); });

    if (body && ['POST', 'PUT', 'PATCH'].includes(method.toUpperCase())) {
      upstream.write(JSON.stringify(body));
    }
    upstream.end();
  });
}

// Streams an Anthropic /v1/messages SSE response and converts it on the fly to
// OpenAI chat.completion.chunk SSE, so OpenAI-only clients (Warp, etc.) work.
function streamAnthropicToOpenAI(url, headers, body, model, clientRes, timeoutMs) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(url);
    const isHttps = parsed.protocol === 'https:';
    const transport = isHttps ? https : http;

    const options = {
      hostname: parsed.hostname,
      port: parsed.port || (isHttps ? 443 : 80),
      path: parsed.pathname + parsed.search,
      method: 'POST',
      headers: { ...headers },
      timeout: timeoutMs || 120000,
    };
    if (isHttps && (PROXY_INSECURE_TLS || isPrivateHost(parsed.hostname))) {
      options.rejectUnauthorized = false;
    }

    const id = 'chatcmpl-' + crypto.randomBytes(12).toString('hex');
    const created = Math.floor(Date.now() / 1000);

    const upstream = transport.request(options, (up) => {
      if (up.statusCode >= 400) {
        let errData = '';
        up.on('data', (c) => (errData += c));
        up.on('end', () => {
          let msg = `HTTP ${up.statusCode}`;
          try { const j = JSON.parse(errData); msg = j.error?.message || j.error || msg; } catch {}
          const e = new Error(msg); e.status = up.statusCode; reject(e);
        });
        return;
      }

      clientRes.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache',
        'Connection': 'keep-alive',
      });
      const send = (obj) => clientRes.write(`data: ${JSON.stringify(obj)}\n\n`);
      const chunk = (delta, finish = null) => send({
        id, object: 'chat.completion.chunk', created, model,
        choices: [{ index: 0, delta, finish_reason: finish }],
      });

      chunk({ role: 'assistant' });

      let buffer = '';
      let finishReason = 'stop';
      const usage = { prompt_tokens: null, completion_tokens: null };
      up.on('data', (data) => {
        buffer += data.toString();
        let nl;
        while ((nl = buffer.indexOf('\n')) >= 0) {
          const line = buffer.slice(0, nl).trim();
          buffer = buffer.slice(nl + 1);
          if (!line.startsWith('data:')) continue;
          const payload = line.slice(5).trim();
          if (!payload) continue;
          let evt;
          try { evt = JSON.parse(payload); } catch { continue; }
          if (evt.type === 'content_block_delta' && evt.delta?.type === 'text_delta') {
            chunk({ content: evt.delta.text });
          } else if (evt.type === 'message_start' && evt.message?.usage) {
            usage.prompt_tokens = evt.message.usage.input_tokens ?? null;
          } else if (evt.type === 'message_delta') {
            // En SSE de Anthropic el usage va al nivel del evento (no en delta)
            // y output_tokens es acumulativo: el último valor es el final.
            if (evt.usage?.output_tokens != null) usage.completion_tokens = evt.usage.output_tokens;
            if (evt.delta?.stop_reason) {
              finishReason = evt.delta.stop_reason === 'end_turn' ? 'stop' : evt.delta.stop_reason;
            }
          }
        }
      });
      up.on('end', () => {
        if (usage.prompt_tokens != null && clientRes.locals?.audit) {
          clientRes.locals.audit.usage = {
            prompt_tokens: usage.prompt_tokens,
            completion_tokens: usage.completion_tokens ?? 0,
          };
        }
        chunk({}, finishReason);
        clientRes.write('data: [DONE]\n\n');
        clientRes.end();
        resolve();
      });
      up.on('error', (err) => { clientRes.end(); reject(err); });
    });

    upstream.on('error', reject);
    upstream.on('timeout', () => { upstream.destroy(); reject(new Error('Timeout')); });
    // Cliente cortó: abortar upstream y resolver (evita promesas colgadas).
    clientRes.on('close', () => { upstream.destroy(); resolve(); });
    upstream.write(JSON.stringify(body));
    upstream.end();
  });
}

function proxyToExternal(ep, subPath, body, reqHeaders) {
  const headers = { 'Content-Type': 'application/json' };

  if (ep.format === 'anthropic') {
    headers['x-api-key'] = ep.apiKey;
    headers['anthropic-version'] = '2023-06-01';
  } else {
    if (ep.apiKey) headers['Authorization'] = `Bearer ${ep.apiKey}`;
  }

  return proxyRequest(ep.url + subPath, 'POST', body, headers);
}

// ============================================================
//  UNIFIED ROUTING - chat forwarding + model catalog
// ============================================================

// Registra el usage de una respuesta no-stream en el contexto de auditoría.
function captureUsage(res, result) {
  if (result && result.usage && res.locals.audit) res.locals.audit.usage = result.usage;
  return result;
}

// En streams OpenAI, pide al proveedor que incluya el usage en el último
// chunk (LM Studio y DeepSeek lo soportan; configurable por si algún
// proveedor compatible rechaza stream_options).
function maybeInjectStreamUsage(body) {
  if (settings.inject_stream_usage && body.stream) {
    body.stream_options = { include_usage: true, ...(body.stream_options || {}) };
  }
  return body;
}

// Reenvía un chat (formato OpenAI) a un endpoint de terceros, convirtiendo a
// Anthropic si hace falta y respetando stream:true. Lanza en error.
function forwardChatToEndpoint(ep, body, res) {
  if (!ep.active) { const e = new Error('Endpoint desactivado'); e.status = 503; throw e; }
  if (!body.model && ep.defaultModel) body.model = ep.defaultModel;
  // Tope de tokens por endpoint (configurable en el panel de proveedores).
  if (ep.maxTokens && (!body.max_tokens || body.max_tokens > ep.maxTokens)) {
    body.max_tokens = ep.maxTokens;
  }
  const timeout = ep.timeoutMs || undefined;
  const wantStream = !!body.stream;

  if (ep.format === 'anthropic') {
    const targetUrl = ep.url + '/v1/messages';
    const targetBody = convertOpenAIToAnthropic(body);
    const headers = {
      'Content-Type': 'application/json',
      'x-api-key': ep.apiKey,
      'anthropic-version': '2023-06-01',
    };
    if (wantStream) {
      targetBody.stream = true;
      return streamAnthropicToOpenAI(targetUrl, headers, targetBody, body.model, res, timeout);
    }
    return proxyRequest(targetUrl, 'POST', targetBody, headers, timeout)
      .then(result => res.json(captureUsage(res, convertAnthropicToOpenAI(result, body.model))));
  }

  // OpenAI-compatible
  const targetUrl = ep.url + '/v1/chat/completions';
  const headers = { 'Content-Type': 'application/json' };
  if (ep.apiKey) headers['Authorization'] = `Bearer ${ep.apiKey}`;
  if (wantStream) return proxyStream(targetUrl, 'POST', maybeInjectStreamUsage(body), headers, res, timeout);
  return proxyRequest(targetUrl, 'POST', body, headers, timeout).then(result => res.json(captureUsage(res, result)));
}

// Reenvía un chat al LM Studio local (passthrough, respeta stream:true).
function forwardChatToLMStudio(body, res) {
  const targetUrl = `${LM_STUDIO_URL}/v1/chat/completions`;
  const headers = { 'Content-Type': 'application/json' };
  if (body && body.stream) return proxyStream(targetUrl, 'POST', maybeInjectStreamUsage(body), headers, res);
  return proxyRequest(targetUrl, 'POST', body, headers).then(result => res.json(captureUsage(res, result)));
}

function forwardChatToLlamaCpp(body, res) {
  const targetUrl = `${LLAMACPP_URL}/v1/chat/completions`;
  const headers = { 'Content-Type': 'application/json' };
  if (body && body.stream) return proxyStream(targetUrl, 'POST', maybeInjectStreamUsage(body), headers, res);
  return proxyRequest(targetUrl, 'POST', body, headers).then(result => res.json(captureUsage(res, result)));
}

// Pide la lista de modelos de un endpoint de terceros. Devuelve array de ids.
async function fetchProviderModels(ep) {
  if (ep.format === 'anthropic') {
    const headers = { 'x-api-key': ep.apiKey, 'anthropic-version': '2023-06-01' };
    const r = await proxyRequest(ep.url + '/v1/models', 'GET', null, headers);
    return (r.data || []).map(m => m.id).filter(Boolean);
  }
  const headers = {};
  if (ep.apiKey) headers['Authorization'] = `Bearer ${ep.apiKey}`;
  const r = await proxyRequest(ep.url + '/v1/models', 'GET', null, headers);
  const arr = r.data || r.models || (Array.isArray(r) ? r : []);
  return arr.map(m => m.id || m.key || m.name).filter(Boolean);
}

// Construye el catálogo unificado: { data:[{id,owned_by}], index: Map<id,[targets]> }.
// index guarda TODOS los proveedores que sirven cada modelo (para fallback),
// en orden de prioridad: LM Studio primero, luego endpoints por fallback_order.
// El primer dueño es el que aparece en owned_by del listado.
async function buildCatalog() {
  const data = [];
  const index = new Map();
  const health = {}; // nombre proveedor -> { ok, error }
  const add = (id, owned_by, target) => {
    if (!id) return;
    let arr = index.get(id);
    if (!arr) {
      index.set(id, arr = []);
      data.push({ id, owned_by });
    }
    arr.push(target);
  };

  // LM Studio (local)
  if (settings.lm_studio_enabled !== false) {
    try {
      const r = await proxyRequest(`${LM_STUDIO_URL}/v1/models`, 'GET', null, {});
      const arr = r.data || r.models || (Array.isArray(r) ? r : []);
      for (const m of arr) {
        const id = m.id || m.key || m.name;
        add(id, 'lmstudio', { kind: 'local', model: id });
      }
      health.lmstudio = { ok: true };
    } catch (err) {
      health.lmstudio = { ok: false, error: err.message };
    }
  }

  // llama.cpp (local)
  if (LLAMACPP_URL && settings.llamacpp_enabled !== false) {
    try {
      const r = await proxyRequest(`${LLAMACPP_URL}/v1/models`, 'GET', null, {});
      const arr = r.data || r.models || (Array.isArray(r) ? r : []);
      for (const m of arr) {
        const id = m.id || m.key || m.name;
        add(id, 'llamacpp', { kind: 'llamacpp', model: id });
      }
      health.llamacpp = { ok: true };
    } catch (err) {
      health.llamacpp = { ok: false, error: err.message };
    }
  }

  // Endpoints de terceros activos, ordenados por fallback_order (menor = antes)
  const activeEps = endpoints.filter(e => e.active)
    .sort((a, b) => (a.fallbackOrder ?? 0) - (b.fallbackOrder ?? 0));
  for (const ep of activeEps) {
    let ids = [];
    try {
      ids = await fetchProviderModels(ep);
      health[ep.name] = { ok: true };
    } catch (err) {
      health[ep.name] = { ok: false, error: err.message };
    }
    if (!ids.length && ep.defaultModel) ids = [ep.defaultModel];
    for (const id of ids) add(id, ep.name, { kind: 'endpoint', endpoint: ep, model: id });
  }

  return { data, index, health, builtAt: new Date().toISOString() };
}

// Catálogo cacheado (TTL corto). Se invalida al mutar endpoints.
let catalogCache = { ts: 0, data: null };
const CATALOG_TTL = 60000;
function invalidateCatalog() { catalogCache = { ts: 0, data: null }; }
async function getCatalog() {
  if (catalogCache.data && (Date.now() - catalogCache.ts) < CATALOG_TTL) return catalogCache.data;
  const cat = await buildCatalog();
  catalogCache = { ts: Date.now(), data: cat };
  return cat;
}

// Resuelve un nombre de modelo a la lista ORDENADA de proveedores que lo
// sirven (el primero es el principal; el resto son fallbacks).
// - "proveedor/modelo" (nombre o id de endpoint) fuerza ese endpoint (sin fallback).
// - Si no, se busca en el catálogo (nombre exacto) → todos los dueños.
// - Si no aparece, va a LM Studio por defecto (compatibilidad).
async function resolveModelAll(model) {
  if (!model) return [{ kind: 'local', model }];

  const slash = model.indexOf('/');
  if (slash > 0) {
    const prefix = model.slice(0, slash);
    const rest = model.slice(slash + 1);
    const ep = endpoints.find(e => e.active &&
      (e.id === prefix || e.name.toLowerCase() === prefix.toLowerCase()));
    if (ep) return [{ kind: 'endpoint', endpoint: ep, model: rest }];
    // Prefijo que no es un endpoint (p.ej. ids estilo HuggingFace): se trata
    // como nombre de modelo completo y se resuelve por catálogo más abajo.
  }

  try {
    const cat = await getCatalog();
    const hits = cat.index.get(model);
    if (hits && hits.length) return hits;
  } catch { /* si el catálogo falla, caemos a LM Studio */ }

  if (settings.lm_studio_enabled === false) return [];
  return [{ kind: 'local', model }];
}

async function fetchJSON(url) {
  const res = await fetch(url, { signal: AbortSignal.timeout(5000) });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

// ============================================================
//  START SERVER
// ============================================================

const httpsServer = https.createServer(sslOptions, app);

httpsServer.listen(HTTPS_PORT, HTTPS_HOST, () => {
  console.log('');
  console.log('='.repeat(60));
  console.log('  API Gateway — LM Studio / llama.cpp');
  console.log('='.repeat(60));
  console.log(`  Web UI:       https://localhost:${HTTPS_PORT}`);
  console.log(`  LM Studio:    ${LM_STUDIO_URL}`);
  if (LLAMACPP_URL) console.log(`  llama.cpp:    ${LLAMACPP_URL}`);
  console.log(`  Endpoints:    ${endpoints.length} configurados`);
  console.log(`  API Keys:     ${dbLayer.listApiKeys().length} en SQLite (hasheadas)`);
  console.log('');
  console.log('  Rutas disponibles:');
  console.log(`    GET  /health                        Health check`);
  console.log(`    GET  /api/gateway/endpoints         Listar endpoints`);
  console.log(`    POST /api/gateway/endpoints         Crear endpoint`);
  console.log(`    GET  /api/gateway/keys              Listar API keys`);
  console.log(`    POST /api/gateway/keys              Crear API key`);
  console.log(`    POST /api/gateway/chat/:id          Chat via endpoint`);
  console.log(`    GET  /api/v1/models                 Modelos (LM + llama.cpp)`);
  console.log(`    ALL  /api/v1/*                      Proxy a LM Studio`);
  console.log(`    ALL  /v1/*                          Proxy OpenAI-compat`);
  console.log('='.repeat(60));
  console.log('');
});

httpsServer.on('error', (err) => {
  if (err.code === 'EADDRINUSE') {
    console.error(`ERROR: El puerto ${HTTPS_PORT} ya está en uso.`);
  } else {
    console.error('Error del servidor HTTPS:', err);
  }
  process.exit(1);
});

process.on('SIGINT', () => {
  console.log('\nCerrando servidor...');
  httpsServer.close(() => process.exit(0));
});

process.on('SIGTERM', () => {
  console.log('\nCerrando servidor...');
  httpsServer.close(() => process.exit(0));
});
