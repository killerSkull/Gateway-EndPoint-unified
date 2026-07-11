// --- State ---
let connectionStatus = 'connecting';
let models = [];
let endpoints = [];
let apiKeys = [];
let logEntries = [];

// --- Auth ---
const TOKEN_KEY = 'adminToken';
let healthTimer = null;
let loginMode = 'token'; // 'token' | 'pin'
let pinSet = false;

function getToken() { try { return sessionStorage.getItem(TOKEN_KEY); } catch { return null; } }
function setToken(t) { try { sessionStorage.setItem(TOKEN_KEY, t); } catch {} }
function clearToken() { try { sessionStorage.removeItem(TOKEN_KEY); } catch {} }

// Wrapper de fetch que inyecta el Bearer admin y centraliza el manejo de 401.
async function apiFetch(url, options = {}) {
  const token = getToken();
  const headers = { ...(options.headers || {}) };
  if (token) headers['Authorization'] = `Bearer ${token}`;
  const res = await fetch(url, { ...options, headers });
  if (res.status === 401) {
    clearToken();
    showLogin();
    throw new Error('No autorizado');
  }
  return res;
}

async function checkPinStatus() {
  try {
    const res = await fetch('/api/gateway/auth-status');
    const data = await res.json();
    pinSet = data.pinSet;
  } catch { pinSet = false; }
}

function applyLoginMode() {
  const pinGroup = document.getElementById('login-pin-group');
  const tokenGroup = document.getElementById('login-token-group');
  const hint = document.getElementById('login-hint');
  const switchBtn = document.getElementById('login-mode-switch');

  if (loginMode === 'pin') {
    pinGroup.classList.remove('hidden');
    tokenGroup.classList.add('hidden');
    hint.textContent = 'Introduce tu PIN de 4 dígitos para acceder.';
    switchBtn.classList.remove('hidden');
    switchBtn.innerHTML = '<i class="fas fa-key"></i> Usar Admin Token';
    setTimeout(() => document.getElementById('login-token')?.focus(), 50);
  } else {
    pinGroup.classList.add('hidden');
    tokenGroup.classList.remove('hidden');
    hint.textContent = 'Introduce el Admin Token para administrar el gateway.';
    switchBtn.classList.add('hidden');
    if (pinSet) {
      // Si hay PIN pero el usuario quiere usar token, mostrar el switch
      switchBtn.classList.remove('hidden');
      switchBtn.innerHTML = '<i class="fas fa-fingerprint"></i> Usar PIN';
    }
    setTimeout(() => document.getElementById('login-token-alt')?.focus(), 50);
  }
}

function toggleLoginMode() {
  loginMode = loginMode === 'pin' ? 'token' : 'pin';
  applyLoginMode();
  document.getElementById('login-error').classList.add('hidden');
}

function showLogin() {
  if (healthTimer) { clearInterval(healthTimer); healthTimer = null; }
  document.getElementById('logout-btn')?.classList.add('hidden');
  loginMode = pinSet ? 'pin' : 'token';
  applyLoginMode();
  const overlay = document.getElementById('login-overlay');
  overlay.classList.remove('hidden');
}

function hideLogin() {
  document.getElementById('login-overlay').classList.add('hidden');
  document.getElementById('logout-btn')?.classList.remove('hidden');
}

// Obtiene el valor del input activo según el modo actual.
function getLoginCredential() {
  if (loginMode === 'pin') {
    return document.getElementById('login-token').value.trim();
  }
  return document.getElementById('login-token-alt').value.trim();
}

// Limpia ambos inputs del login.
function clearLoginInputs() {
  const pinInput = document.getElementById('login-token');
  const tokenInput = document.getElementById('login-token-alt');
  if (pinInput) pinInput.value = '';
  if (tokenInput) tokenInput.value = '';
}

async function submitLogin(e) {
  e.preventDefault();
  const credential = getLoginCredential();
  const errEl = document.getElementById('login-error');
  if (!credential) return;

  try {
    const res = await fetch('/api/gateway/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ credential }),
    });
    if (!res.ok) throw new Error('invalid');
    const data = await res.json();
    if (!data.authenticated) throw new Error('invalid');

    setToken(data.token);
    errEl.classList.add('hidden');
    clearLoginInputs();
    hideLogin();

    // Si no hay PIN configurado y entró con Admin Token, ofrecer crear uno.
    if (!data.pinSet && loginMode === 'token') {
      showPinSetup();
    } else {
      startApp();
    }
  } catch {
    clearToken();
    errEl.classList.remove('hidden');
  }
}

// --- PIN Setup ---
function showPinSetup() {
  document.getElementById('pin-setup-overlay').classList.remove('hidden');
  setTimeout(() => document.getElementById('pin-setup-input')?.focus(), 50);
}

function hidePinSetup() {
  document.getElementById('pin-setup-overlay').classList.add('hidden');
}

async function submitPinSetup(e) {
  e.preventDefault();
  const input = document.getElementById('pin-setup-input');
  const errEl = document.getElementById('pin-setup-error');
  const errText = document.getElementById('pin-setup-error-text');
  const pin = input.value.trim();

  if (!/^\d{4}$/.test(pin)) {
    errText.textContent = 'El PIN debe tener exactamente 4 dígitos';
    errEl.classList.remove('hidden');
    return;
  }

  const token = getToken();
  try {
    const res = await fetch('/api/gateway/auth/set-pin', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ credential: token, pin }),
    });
    if (!res.ok) throw new Error('invalid');
    pinSet = true;
    errEl.classList.add('hidden');
    input.value = '';
    hidePinSetup();
    showToast('PIN configurado correctamente', 'success');
    startApp();
  } catch {
    errText.textContent = 'Error al guardar el PIN';
    errEl.classList.remove('hidden');
  }
}

function skipPinSetup() {
  hidePinSetup();
  startApp();
}

function logout() {
  clearToken();
  showLogin();
}

// Arranca la app una vez autenticado.
function startApp() {
  loadEndpoints();
  loadApiKeys();
  loadSettings();
  checkHealth();
  if (!healthTimer) healthTimer = setInterval(checkHealth, 5000);
  loadModels();
}

// --- Init ---
document.addEventListener('DOMContentLoaded', async () => {
  initTheme();
  await checkPinStatus();
  const token = getToken();
  if (!token) return showLogin();
  // Validar el token guardado antes de arrancar.
  try {
    const res = await fetch('/api/gateway/status', { headers: { 'Authorization': `Bearer ${token}` } });
    if (!res.ok) throw new Error('invalid');
    hideLogin();
    startApp();
  } catch {
    clearToken();
    showLogin();
  }
});

// --- Tab Navigation ---
function switchTab(tab) {
  document.querySelectorAll('.tab-content').forEach(el => el.classList.add('hidden'));
  document.querySelectorAll('.tab-btn').forEach(el => el.classList.remove('active'));
  document.getElementById(`tab-${tab}`).classList.remove('hidden');
  document.querySelector(`[data-tab="${tab}"]`).classList.add('active');
  if (tab === 'models') loadModels();
  if (tab === 'settings') loadSettings();
}

// --- Health Check ---
async function checkHealth() {
  try {
    const res = await apiFetch('/api/gateway/status');
    const data = await res.json();
    if (data.status === 'ok') {
      window.LM_STUDIO_URL = data.backend;
      window.LLAMACPP_URL = data.llamacppUrl || '';
      const lmOk = data.lmStudioEnabled === false || data.lmStudioOnline;
      const cppOk = !data.llamacppEnabled || data.llamacppOnline;
      const allOk = lmOk && cppOk;
      updateStatus(allOk ? 'connected' : 'partial', allOk ? 'Conectado' : 'Parcial');
      updateLMStatus(data.lmStudioOnline, data.backend, data.lmStudioEnabled);
      updateLlamaCppStatus(data.llamacppOnline, data.llamacppEnabled, data.llamacppUrl);
    } else {
      updateStatus('disconnected', 'Error');
      updateLMStatus(false);
      updateLlamaCppStatus(false, false);
    }
  } catch {
    updateStatus('disconnected', 'Desconectado');
    updateLMStatus(false);
    updateLlamaCppStatus(false, false);
  }
}

function updateStatus(status, text) {
  connectionStatus = status;
  const el = document.getElementById('global-status');
  const colors = { connected: 'bg-emerald-500', disconnected: 'bg-red-500', partial: 'bg-yellow-400', connecting: 'bg-yellow-400' };
  el.innerHTML = `
    <span class="relative flex h-2.5 w-2.5">
      ${status === 'connecting' ? `<span class="animate-ping absolute inline-flex h-full w-full rounded-full bg-yellow-400 opacity-75"></span>` : ''}
      <span class="relative inline-flex rounded-full h-2.5 w-2.5 ${colors[status]}"></span>
    </span>
    <span class="text-xs font-medium txt">${text}</span>`;
}

function updateLMStatus(online, backend, enabled) {
  const card = document.getElementById('lm-status-card');
  const dot = document.getElementById('lm-status-dot');
  if (enabled === false) {
    card.innerHTML = `
      <div class="w-12 h-12 rounded-full bg-slate-500/10 flex items-center justify-center mx-auto mb-2">
        <i class="fas fa-toggle-off text-slate-400 text-xl"></i>
      </div>
      <p class="text-lg font-bold text-slate-400">Desactivado</p>
      <p class="text-xs txt-dim mt-1">LM Studio deshabilitado</p>`;
    dot.innerHTML = `<span class="flex h-3 w-3"><span class="relative inline-flex rounded-full h-3 w-3 bg-slate-600"></span></span>`;
    return;
  }
  if (online) {
    card.innerHTML = `
      <div class="w-12 h-12 rounded-full bg-emerald-500/10 flex items-center justify-center mx-auto mb-2 animate-connection-pulse">
        <i class="fas fa-check text-emerald-400 text-xl"></i>
      </div>
      <p class="text-lg font-bold text-emerald-400">Online</p>
      <p class="text-xs txt-dim mt-1">${backend || 'LM Studio'}</p>`;
    dot.innerHTML = `<span class="flex h-3 w-3"><span class="relative inline-flex rounded-full h-3 w-3 status-connected"></span></span>`;
    addLog('connected', 'Conexión exitosa con LM Studio');
  } else {
    card.innerHTML = `
      <div class="w-12 h-12 rounded-full bg-red-500/10 flex items-center justify-center mx-auto mb-2 animate-disconnect-pulse">
        <i class="fas fa-times text-red-400 text-xl"></i>
      </div>
      <p class="text-lg font-bold text-red-400">Offline</p>
      <p class="text-xs txt-dim mt-1">No se detectó LM Studio</p>`;
    dot.innerHTML = `<span class="flex h-3 w-3"><span class="relative inline-flex rounded-full h-3 w-3 status-disconnected"></span></span>`;
    addLog('error', 'No se pudo conectar a LM Studio');
  }
}

function updateLlamaCppStatus(online, enabled, url) {
  const card = document.getElementById('llamacpp-status-card');
  const dot = document.getElementById('llamacpp-status-dot');
  const container = document.getElementById('llamacpp-card');
  if (!card) return;
  if (!enabled) {
    container?.classList.add('hidden');
    return;
  }
  container?.classList.remove('hidden');
  if (online) {
    card.innerHTML = `
      <div class="w-12 h-12 rounded-full bg-emerald-500/10 flex items-center justify-center mx-auto mb-2 animate-connection-pulse">
        <i class="fas fa-check text-emerald-400 text-xl"></i>
      </div>
      <p class="text-lg font-bold text-emerald-400">Online</p>
      <p class="text-xs txt-dim mt-1">${url || 'llama.cpp'}</p>`;
    dot.innerHTML = `<span class="flex h-3 w-3"><span class="relative inline-flex rounded-full h-3 w-3 status-connected"></span></span>`;
    addLog('connected', 'Conexión exitosa con llama.cpp');
  } else {
    card.innerHTML = `
      <div class="w-12 h-12 rounded-full bg-red-500/10 flex items-center justify-center mx-auto mb-2 animate-disconnect-pulse">
        <i class="fas fa-times text-red-400 text-xl"></i>
      </div>
      <p class="text-lg font-bold text-red-400">Offline</p>
      <p class="text-xs txt-dim mt-1">llama.cpp no responde</p>`;
    dot.innerHTML = `<span class="flex h-3 w-3"><span class="relative inline-flex rounded-full h-3 w-3 status-disconnected"></span></span>`;
    addLog('error', 'No se pudo conectar a llama.cpp');
  }
}

// --- Connection Log ---
function addLog(type, message) {
  const time = new Date().toLocaleTimeString('es-ES');
  const colors = { connected: 'text-emerald-400', error: 'text-red-400', info: 'text-primary-400', warning: 'text-yellow-400', request: 'txt' };
  const icons = { connected: 'fa-check-circle', error: 'fa-exclamation-circle', info: 'fa-info-circle', warning: 'fa-exclamation-triangle', request: 'fa-arrow-right' };
  const log = document.getElementById('connection-log');
  if (logEntries.length === 0) log.innerHTML = '';
  logEntries.push({ type, message, time });
  const entry = document.createElement('div');
  entry.className = `log-entry flex items-start gap-2 ${colors[type] || 'txt'}`;
  entry.innerHTML = `<span class="txt-dim shrink-0">${time}</span><i class="fas ${icons[type] || 'fa-circle'} text-[10px] mt-0.5 shrink-0"></i><span>${message}</span>`;
  log.appendChild(entry);
  log.scrollTop = log.scrollHeight;
}

function clearLog() {
  logEntries = [];
  document.getElementById('connection-log').innerHTML = '<div class="txt-dim italic">Esperando eventos...</div>';
}

// --- Models ---
async function loadModels() {
  try {
    const res = await apiFetch('/api/v1/models');
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    console.log('[Models] Raw response:', data);
    // LM Studio can return: { data: [...] } or { models: [...] } or just [...]
    if (Array.isArray(data)) {
      models = data;
    } else if (data.data && Array.isArray(data.data)) {
      models = data.data;
    } else if (data.models && Array.isArray(data.models)) {
      models = data.models;
    } else {
      models = [];
    }
    console.log('[Models] Parsed:', models);
    renderModels();
    updateModelsCount();
    addLog('info', `Modelos cargados: ${models.length}`);
  } catch (e) {
    console.error('[Models] Error:', e);
    models = [];
    renderModels();
    updateModelsCount();
  }
}

function getModelId(m) {
  return m.key || m.id || m.name || m.model || 'unknown';
}

function getModelName(m) {
  return m.display_name || m.key || m.id || m.name || 'Unknown';
}

function isModelLoaded(m) {
  return m.loaded_instances && m.loaded_instances.length > 0;
}

function getModelProvider(m) {
  return m.provider || 'lmstudio';
}

function renderModels() {
  const container = document.getElementById('models-list');
  if (!models.length) {
    container.innerHTML = `<div class="text-center py-8 txt"><i class="fas fa-cube text-3xl mb-3 opacity-30"></i><p class="text-sm">No hay modelos disponibles</p></div>`;
    return;
  }
  container.innerHTML = models.map((m, i) => {
    const provider = getModelProvider(m);
    const isLlamacpp = provider === 'llamacpp';
    const loaded = isLlamacpp || isModelLoaded(m);
    const instanceId = loaded && !isLlamacpp ? m.loaded_instances[0].id : '';
    const ctxLen = loaded && m.loaded_instances?.[0]?.config?.context_length ? m.loaded_instances[0].config.context_length : null;
    const providerColor = isLlamacpp ? 'bg-purple-500/10 text-purple-400' : 'bg-primary-500/10 text-primary-400';
    const providerLabel = isLlamacpp ? 'llama.cpp' : 'LM Studio';
    const iconLoaded = isLlamacpp ? 'fa-microchip text-purple-400' : 'fa-play text-emerald-400';
    return `
    <div class="model-card group animate-slide-up flex flex-col sm:flex-row sm:items-center justify-between gap-3 ${loaded ? 'border-emerald-500/20' : ''}" style="animation-delay:${i * 50}ms">
      <div class="flex items-center gap-3 flex-1 min-w-0">
        <div class="w-10 h-10 rounded-xl shrink-0 ${loaded ? (isLlamacpp ? 'bg-purple-500/10' : 'bg-emerald-500/10') : 'surface-2'} flex items-center justify-center">
          <i class="fas ${isLlamacpp ? 'fa-microchip text-purple-400' : (loaded ? 'fa-play text-emerald-400' : 'fa-cube txt-dim')}"></i>
        </div>
        <div class="min-w-0">
          <div class="flex items-center gap-2 flex-wrap">
            <p class="font-medium txt-strong truncate">${getModelName(m)}</p>
            <button onclick="event.stopPropagation(); copyToClipboard('${getModelName(m)}')" class="btn-icon text-xs hover:text-primary-400 transition-all" title="Copiar nombre">
              <i class="fas fa-copy"></i>
            </button>
            ${loaded ? '<span class="badge badge-success text-[10px]"><i class="fas fa-circle text-[6px] mr-1"></i>Cargado</span>' : '<span class="badge badge-neutral text-[10px]">Disponible</span>'}
            <span class="badge text-[10px] ${providerColor}">${providerLabel}</span>
          </div>
          <div class="flex items-center gap-1.5 text-xs txt-dim mt-0.5 flex-wrap">
            <span class="badge badge-neutral text-[10px]">${m.type || 'llm'}</span>
            ${m.params_string ? `<span class="badge badge-neutral text-[10px]">${m.params_string}</span>` : ''}
            ${m.quantization?.name ? `<span class="badge badge-neutral text-[10px]">${m.quantization.name}</span>` : ''}
            ${m.format ? `<span class="badge badge-neutral text-[10px]">${m.format.toUpperCase()}</span>` : ''}
            ${ctxLen ? `<span class="text-emerald-500/70">${(ctxLen/1000).toFixed(0)}k ctx</span>` : ''}
          </div>
        </div>
      </div>
      <div class="flex items-center gap-2 shrink-0">
        ${isLlamacpp
          ? '<span class="text-xs txt-dim italic">Siempre activo</span>'
          : (loaded
            ? `<button onclick="unloadModel('${instanceId}')" class="btn-danger btn-sm"><i class="fas fa-stop"></i>Descargar</button>`
            : `<button onclick="loadModelByKey('${getModelId(m)}')" class="btn-success btn-sm"><i class="fas fa-play"></i>Cargar</button>`)
        }
      </div>
    </div>`;
  }).join('');
}

function updateModelsCount() {
  const loaded = models.filter(m => isModelLoaded(m)).length;
  document.getElementById('models-count').innerHTML = `<span class="text-4xl font-bold txt-strong animate-bounce-in">${loaded}<span class="text-lg txt-dim">/${models.length}</span></span><p class="text-sm txt mt-1">modelos cargados</p>`;
}


async function loadModelByKey(modelKey) {
  if (!modelKey) return showToast('Modelo no válido', 'warning');
  try {
    addLog('info', `Cargando modelo: ${modelKey}`);
    const res = await apiFetch('/api/v1/models/load', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ model: modelKey }) });
    if (res.ok) { showToast(`Modelo cargado`, 'success'); addLog('connected', `Modelo ${modelKey} cargado`); setTimeout(loadModels, 2000); }
    else { const err = await res.json().catch(() => ({})); showToast(err.error || 'Error cargando modelo', 'error'); }
  } catch { showToast('Error de conexión', 'error'); }
}

async function loadModel() {
  const model = document.getElementById('model-to-load').value.trim();
  if (!model) return showToast('Ingresa el nombre del modelo', 'warning');
  await loadModelByKey(model);
}

async function unloadModel(instanceId) {
  try {
    addLog('warning', `Descargando instancia: ${instanceId}`);
    const res = await apiFetch('/api/v1/models/unload', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ model: instanceId }) });
    if (res.ok) { showToast(`Modelo descargado`, 'success'); addLog('connected', `Instancia ${instanceId} descargada`); setTimeout(loadModels, 2000); }
    else { const err = await res.json().catch(() => ({})); showToast(err.error || 'Error descargando', 'error'); }
  } catch { showToast('Error descargando modelo', 'error'); }
}

// --- Settings ---
let appSettings = {};

async function loadSettings() {
  try {
    const res = await apiFetch('/api/gateway/settings');
    appSettings = await res.json();
  } catch { appSettings = {}; }
  renderSettings();
}

function renderSettings() {
  const container = document.getElementById('settings-providers-list');
  if (!container) return;

  const lmUrl = window.LM_STUDIO_URL || 'http://localhost:1234';
  const cppUrl = window.LLAMACPP_URL || '';
  const cppConfigured = !!cppUrl;
  const lmEnabled = appSettings.lm_studio_enabled !== false;
  const cppEnabled = appSettings.llamacpp_enabled !== false;

  container.innerHTML = `
    <div class="flex items-center justify-between p-4 rounded-xl surface-1 border bdr">
      <div class="flex items-center gap-3">
        <div class="w-10 h-10 rounded-xl bg-primary-500/10 flex items-center justify-center">
          <i class="fas fa-server text-primary-400"></i>
        </div>
        <div>
          <p class="font-medium txt-strong">LM Studio</p>
          <p class="text-xs txt-dim">${lmUrl}</p>
        </div>
      </div>
      <label class="relative inline-flex items-center cursor-pointer">
        <input type="checkbox" class="sr-only peer" ${lmEnabled ? 'checked' : ''} onchange="toggleLocalProvider('lm_studio_enabled', this.checked)">
        <div class="w-11 h-6 bg-slate-600 rounded-full peer peer-checked:bg-emerald-500 peer-checked:after:translate-x-full after:content-[''] after:absolute after:top-0.5 after:start-[2px] after:bg-white after:rounded-full after:h-5 after:w-5 after:transition-all"></div>
      </label>
    </div>
    <div class="flex items-center justify-between p-4 rounded-xl surface-1 border bdr ${cppConfigured ? '' : 'opacity-50'}">
      <div class="flex items-center gap-3">
        <div class="w-10 h-10 rounded-xl bg-purple-500/10 flex items-center justify-center">
          <i class="fas fa-microchip text-purple-400"></i>
        </div>
        <div>
          <p class="font-medium txt-strong">llama.cpp</p>
          <p class="text-xs txt-dim">${cppConfigured ? cppUrl : 'No configurado'}</p>
        </div>
      </div>
      <label class="relative inline-flex items-center cursor-pointer">
        <input type="checkbox" class="sr-only peer" ${cppConfigured ? (cppEnabled ? 'checked' : '') : 'disabled'} onchange="toggleLocalProvider('llamacpp_enabled', this.checked)">
        <div class="w-11 h-6 bg-slate-600 rounded-full peer peer-checked:bg-emerald-500 peer-checked:after:translate-x-full after:content-[''] after:absolute after:top-0.5 after:start-[2px] after:bg-white after:rounded-full after:h-5 after:w-5 after:transition-all"></div>
      </label>
    </div>`;
}

async function toggleLocalProvider(key, checked) {
  try {
    const res = await apiFetch('/api/gateway/settings', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ [key]: checked }),
    });
    if (res.ok) {
      appSettings[key] = checked;
      showToast(`${key === 'lm_studio_enabled' ? 'LM Studio' : 'llama.cpp'} ${checked ? 'activado' : 'desactivado'}`, 'info');
      addLog('info', `Proveedor ${key === 'lm_studio_enabled' ? 'LM Studio' : 'llama.cpp'} ${checked ? 'activado' : 'desactivado'}`);
      loadModels();
    }
  } catch { showToast('Error al guardar configuración', 'error'); }
}

// --- Endpoints ---
async function loadEndpoints() {
  try {
    const res = await apiFetch('/api/gateway/endpoints');
    endpoints = await res.json();
  } catch { endpoints = []; }
  renderEndpoints();
  updateEndpointsCount();
}

function addPresetEndpoint(provider) {
  const presets = {
    deepseek: { name: 'DeepSeek', format: 'openai', url: 'https://api.deepseek.com', apiKey: '', defaultModel: 'deepseek-chat', logo: 'deepseek.svg', color: 'blue' },
    anthropic: { name: 'Anthropic', format: 'anthropic', url: 'https://api.anthropic.com', apiKey: '', defaultModel: 'claude-3-5-sonnet-20241022', logo: 'anthropic.svg', color: 'stone' },
    openai: { name: 'OpenAI', format: 'openai', url: 'https://api.openai.com', apiKey: '', defaultModel: 'gpt-4o', logo: 'openai.svg', color: 'emerald' },
  };
  const preset = presets[provider];
  if (endpoints.find(e => e.name === preset.name)) return showToast(`${preset.name} ya existe`, 'warning');
  createEndpoint(preset);
}

async function addCustomEndpoint() {
  const name = document.getElementById('ep-name').value.trim();
  const format = document.getElementById('ep-format').value;
  const url = document.getElementById('ep-url').value.trim();
  const apiKey = document.getElementById('ep-key').value.trim();
  const defaultModel = document.getElementById('ep-model').value.trim();
  if (!name || !url) return showToast('Nombre y URL son requeridos', 'warning');
  await createEndpoint({ name, format, url, apiKey, defaultModel, icon: 'fa-plug', color: 'primary', logo: '' });
  ['ep-name', 'ep-url', 'ep-key', 'ep-model'].forEach(id => document.getElementById(id).value = '');
}

async function createEndpoint(data) {
  try {
    const res = await apiFetch('/api/gateway/endpoints', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data) });
    if (res.ok) {
      showToast(`${data.name} agregado`, 'success');
      addLog('info', `Endpoint "${data.name}" creado`);
      loadEndpoints();
    }
  } catch { showToast('Error creando endpoint', 'error'); }
}

async function removeEndpoint(id) {
  await apiFetch(`/api/gateway/endpoints/${id}`, { method: 'DELETE' });
  showToast('Endpoint eliminado', 'success');
  loadEndpoints();
}

async function toggleEndpoint(id) {
  const ep = endpoints.find(e => e.id === id);
  if (!ep) return;
  await apiFetch(`/api/gateway/endpoints/${id}`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ active: !ep.active }) });
  showToast(`${ep.name} ${ep.active ? 'desactivado' : 'activado'}`, 'info');
  loadEndpoints();
}

async function updateEndpointKey(id, key) {
  await apiFetch(`/api/gateway/endpoints/${id}`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ apiKey: key }) });
  showToast('API Key actualizada', 'success');
}

function renderEndpoints() {
  const container = document.getElementById('endpoints-list');
  if (!endpoints.length) {
    container.innerHTML = `<div class="text-center py-10 txt-dim"><i class="fas fa-plug text-4xl mb-3 opacity-20"></i><p class="text-sm">No hay endpoints configurados</p><p class="text-xs txt-dim mt-1">Agrega uno desde arriba</p></div>`;
    return;
  }
  container.innerHTML = endpoints.map(ep => {
    const colors = { blue: 'blue', orange: 'orange', emerald: 'emerald', primary: 'primary', stone: 'stone' };
    const c = colors[ep.color] || 'primary';
    const hasLogo = ep.logo;
    const logoCls = hasLogo && ep.logo === 'anthropic.svg' ? 'endpoint-logo endpoint-logo-invert' : 'endpoint-logo';
    const iconHtml = hasLogo
      ? `<img src="/images/${ep.logo}" class="${logoCls}" alt="${ep.name}">`
      : `<i class="fas ${ep.icon || 'fa-plug'} text-${c}-400"></i>`;
    return `
    <div class="model-card animate-slide-up flex flex-col sm:flex-row sm:items-center justify-between gap-3 ${ep.active ? '' : 'opacity-50'}">
      <div class="flex items-center gap-3 flex-1 min-w-0">
        <div class="w-10 h-10 rounded-xl shrink-0 bg-${c}-500/10 flex items-center justify-center">
          ${iconHtml}
        </div>
        <div class="min-w-0">
          <div class="flex items-center gap-2 flex-wrap">
            <p class="font-medium txt-strong truncate">${ep.name}</p>
            ${ep.active ? '<span class="badge badge-success text-[10px]">Activo</span>' : '<span class="badge badge-neutral text-[10px]">Inactivo</span>'}
            ${ep.format === 'anthropic' ? '<span class="badge badge-warning text-[10px]">Anthropic</span>' : '<span class="badge badge-info text-[10px]">OpenAI</span>'}
          </div>
          <p class="text-xs txt-dim truncate mt-0.5">${ep.url}</p>
          <div class="flex items-center gap-2 text-xs txt-dim mt-0.5">
            <span>Modelo: ${ep.defaultModel || '<span class="italic">sin definir</span>'}</span>
            <span>·</span>
            <span>${ep.apiKey ? '<i class="fas fa-check-circle text-emerald-500/70"></i> Key configurada' : '<i class="fas fa-exclamation-circle text-yellow-500/70"></i> Sin key'}</span>
          </div>
        </div>
      </div>
      <div class="flex items-center gap-1.5 shrink-0">
        <button onclick="promptApiKey('${ep.id}', '${ep.name}')" class="btn-icon bg-yellow-500/10 hover:bg-yellow-500/20 text-yellow-400" title="Configurar API Key">
          <i class="fas fa-key text-xs"></i>
        </button>
        <button onclick="toggleEndpoint('${ep.id}')" class="btn-icon ${ep.active ? 'bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-400' : 'surface-1 txt-dim'}" title="${ep.active ? 'Desactivar' : 'Activar'}">
          <i class="fas ${ep.active ? 'fa-toggle-on' : 'fa-toggle-off'} text-sm"></i>
        </button>
        <button onclick="removeEndpoint('${ep.id}')" class="btn-icon bg-red-500/10 hover:bg-red-500/20 text-red-400" title="Eliminar">
          <i class="fas fa-trash text-xs"></i>
        </button>
      </div>
    </div>`;
  }).join('');
}

function promptApiKey(id, name) {
  const key = prompt(`Ingresa la API Key para ${name}:`);
  if (key !== null) updateEndpointKey(id, key);
}

function updateEndpointsCount() {
  const active = endpoints.filter(e => e.active).length;
  document.getElementById('endpoints-count').innerHTML = `<span class="text-4xl font-bold txt-strong animate-bounce-in">${active}</span><p class="text-sm txt mt-1">endpoints activos</p>`;
  const subtitle = document.getElementById('endpoints-subtitle');
  if (subtitle) subtitle.textContent = `${endpoints.length} configurados, ${active} activos`;
}

// --- API Keys ---
async function loadApiKeys() {
  try {
    const res = await apiFetch('/api/gateway/keys');
    apiKeys = await res.json();
  } catch { apiKeys = []; }
  renderApiKeys();
}

async function createApiKey() {
  const name = prompt('Nombre para la API Key:');
  if (!name) return;
  try {
    const res = await apiFetch('/api/gateway/keys', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name }) });
    const key = await res.json();
    showToast(`API Key creada. Guarda: ${key.key}`, 'success');
    loadApiKeys();
  } catch { showToast('Error creando API key', 'error'); }
}

async function deleteApiKey(id) {
  await apiFetch(`/api/gateway/keys/${id}`, { method: 'DELETE' });
  showToast('API Key eliminada', 'success');
  loadApiKeys();
}

function renderApiKeys() {
  const container = document.getElementById('api-keys-list');
  if (!container) return;
  if (!apiKeys.length) {
    container.innerHTML = `<div class="text-center py-8 txt-dim text-sm"><i class="fas fa-key text-3xl mb-3 opacity-20"></i><p>No hay API keys generadas</p><p class="text-xs txt-dim mt-1">Crea una para acceder desde aplicaciones externas</p></div>`;
    return;
  }
  container.innerHTML = apiKeys.map(k => `
    <div class="kv-row flex items-center justify-between p-3 rounded-xl group">
      <div class="flex items-center gap-3 min-w-0">
        <div class="w-8 h-8 rounded-lg bg-yellow-500/10 flex items-center justify-center shrink-0">
          <i class="fas fa-key text-yellow-400 text-xs"></i>
        </div>
        <div class="min-w-0">
          <p class="text-sm font-medium txt-strong truncate">${k.name}</p>
          <div class="flex items-center gap-2 text-xs txt-dim flex-wrap">
            <code class="code-chip">${k.key}</code>
            <button onclick="event.stopPropagation(); copyToClipboard('${k.key}')" class="btn-icon text-xs txt-dim hover:text-primary-400" title="Copiar API Key">
              <i class="fas fa-copy"></i>
            </button>
            <span>·</span>
            <span>${new Date(k.createdAt).toLocaleDateString()}</span>
          </div>
        </div>
      </div>
      <button onclick="deleteApiKey('${k.id}')" class="btn-icon bg-red-500/10 hover:bg-red-500/20 text-red-400" title="Eliminar">
        <i class="fas fa-trash text-xs"></i>
      </button>
    </div>`).join('');
}

// --- Toast ---
function showToast(message, type = 'info') {
  const container = document.getElementById('toast-container');
  const colors = { success: 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400', error: 'bg-red-500/10 border-red-500/30 text-red-400', warning: 'bg-yellow-500/10 border-yellow-500/30 text-yellow-400', info: 'bg-primary-500/10 border-primary-500/30 text-primary-400' };
  const icons = { success: 'fa-check-circle', error: 'fa-exclamation-circle', warning: 'fa-exclamation-triangle', info: 'fa-info-circle' };
  const toast = document.createElement('div');
  toast.className = `toast flex items-center gap-3 px-4 py-3 rounded-xl border ${colors[type]} backdrop-blur-sm`;
  toast.innerHTML = `<i class="fas ${icons[type]}"></i><span class="text-sm font-medium">${message}</span>`;
  container.appendChild(toast);
  setTimeout(() => { toast.style.opacity = '0'; toast.style.transform = 'translateX(100px)'; toast.style.transition = 'all 0.3s ease-out'; setTimeout(() => toast.remove(), 300); }, 3000);
}


function copyToClipboard(text) {
  navigator.clipboard.writeText(text).then(() => showToast('Copiado al portapapeles', 'success')).catch(() => showToast('Error al copiar', 'error'));
}

function escapeHtml(str) { const d = document.createElement('div'); d.textContent = str; return d.innerHTML; }
function applyThemeIcon(isDark) {
  const icon = document.querySelector('#theme-toggle i');
  if (icon) icon.className = isDark ? 'fas fa-sun' : 'fas fa-moon';
}
function toggleTheme() {
  const isDark = document.documentElement.classList.toggle('dark');
  try { localStorage.setItem('theme', isDark ? 'dark' : 'light'); } catch {}
  applyThemeIcon(isDark);
}
function initTheme() {
  let saved;
  try { saved = localStorage.getItem('theme'); } catch {}
  const isDark = saved ? saved === 'dark' : document.documentElement.classList.contains('dark');
  document.documentElement.classList.toggle('dark', isDark);
  applyThemeIcon(isDark);
}
function toggleHelp() {
  const modal = document.getElementById('help-modal');
  modal.classList.toggle('hidden');
  document.body.style.overflow = modal.classList.contains('hidden') ? '' : 'hidden';
}
function closeHelp(e) {
  if (e && e.target !== e.currentTarget) return;
  document.getElementById('help-modal').classList.add('hidden');
  document.body.style.overflow = '';
}
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') closeHelp();
});
