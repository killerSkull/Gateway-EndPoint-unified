# LM Studio / llama.cpp API Gateway

Gateway HTTPS que expone tus servidores locales (**LM Studio** y/o **llama.cpp**) como una API **compatible con OpenAI** (con soporte de **streaming**), incluye un **panel web** de administración y permite agregar **endpoints de terceros** (DeepSeek, Anthropic, OpenAI) consumibles desde un único lugar con formato unificado.

Pensado para publicarse en internet de forma segura mediante **Cloudflare Tunnel**, sin abrir puertos en tu router, para usarlo desde clientes como **Warp**, apps de IA o scripts.

---

## ✨ Características

- 🔌 API compatible con OpenAI (`/v1/chat/completions`, `/v1/models`) sobre LM Studio y/o llama.cpp.
- ⚡ **Streaming (SSE)** real, tanto para servidores locales como para endpoints de terceros.
- 🔄 Conversión automática de formato **OpenAI ↔ Anthropic** (incluido el stream).
- 🖥️ Panel web (tema claro/oscuro) para gestionar modelos, endpoints, API keys y probar el chat.
- 🏠 Soporte dual local: **LM Studio** y **llama.cpp** (actívalos/desactívalos desde el panel).
- 🔢 **PIN de 4 dígitos** para acceso rápido al panel (luego del primer login con Admin Token).
- 🔐 Soporte de API keys propias (`gw_...`) para autenticar apps externas.
- 🌐 Publicación segura vía Cloudflare Tunnel (TLS válido sin abrir puertos).
- ♻️ Arranque automático con `systemd`.

---

## 🏗️ Arquitectura

```
Cliente (Warp / curl / app)
        │  HTTPS (cert válido de Cloudflare)
        ▼
   Cloudflare Edge  ──(túnel cifrado)──►  cloudflared (tu PC)
                                              │  https://localhost:3443
                                              ▼
                                        Gateway (este proyecto)
                                         │            │
                                         ▼            ▼
                                   LM Studio    llama.cpp
                                   (local)      (local, opcional)
```

---

## 📋 Requisitos

- **Node.js** 18+ (probado en 22)
- **LM Studio** y/o **llama.cpp server** corriendo con el servidor local activo
- **cloudflared** (para exponerlo a internet) — opcional para uso solo local

---

## 🚀 Instalación

```bash
git clone <URL_DE_TU_REPO>
cd Gateway
npm install
```

### 1. Configurar variables de entorno

Copia el ejemplo y edítalo con tus datos:

```bash
cp .env.example .env
```

| Variable | Descripción | Ejemplo |
|----------|-------------|---------|
| `LM_STUDIO_HOST` | Host de LM Studio (sin puerto) | `http://192.168.0.100` |
| `LM_STUDIO_PORT` | Puerto de LM Studio | `1234` |
| `LLAMACPP_HOST` | Host de llama.cpp (opcional, vacío si no se usa) | `http://192.168.0.100` |
| `LLAMACPP_PORT` | Puerto de llama.cpp server | `8080` |
| `HTTPS_PORT` | Puerto del gateway | `3443` |
| `HTTPS_HOST` | Interfaz de escucha | `0.0.0.0` |
| `ADMIN_TOKEN` | **Obligatorio.** Token de administración (panel + gestión). Sin él no arranca | `openssl rand -hex 32` |
| `PROXY_INSECURE_TLS` | Aceptar certs auto-firmados en destinos no locales | `false` |

### 2. Generar certificados TLS (auto-firmados)

```bash
npm run generate-certs
```

> Genera `certs/key.pem` y `certs/cert.pem`. **Nunca** se suben al repo (están en `.gitignore`).

### 3. Arrancar

```bash
npm start
```

Panel web en `https://localhost:3443` (el navegador avisará por el cert auto-firmado, es normal en local).

### 4. Primer acceso y PIN

Al abrir el panel por primera vez, se solicita el `ADMIN_TOKEN`. Una vez validado, el sistema pide crear un **PIN de 4 dígitos**. En visitas posteriores solo se ingresa el PIN (mucho más rápido). El `ADMIN_TOKEN` siempre puede usarse como alternativa desde el botón "Usar Admin Token".

El PIN se guarda hasheado (SHA-256 + salt) en `data/pin.json`.

---

## 🔑 ¿Dónde van las API keys y los endpoints?

Todo lo sensible vive en la carpeta `data/`. Los archivos se crean solos en el primer arranque o desde el panel web.

| Archivo | Contiene |
|---------|----------|
| `.env` | IPs/puertos internos |
| `certs/*.pem` | Clave privada TLS |
| `data/endpoints.json` | Endpoints de terceros **con sus API keys** (ej. `sk-...` de DeepSeek) |
| `data/api-keys.json` | Tus claves `gw_...` de acceso |
| `data/pin.json` | Hash del PIN de acceso al panel |
| `data/*.example.json` | Plantillas de ejemplo (sin secretos) |

**Ejemplo** de `data/endpoints.json` (ver `data/endpoints.example.json`):

```json
[
  {
    "id": "uuid",
    "name": "DeepSeek",
    "format": "openai",
    "url": "https://api.deepseek.com",
    "apiKey": "sk-TU_CLAVE_AQUI",
    "defaultModel": "deepseek-chat",
    "active": true
  }
]
```

La forma recomendada de añadir endpoints y claves es desde el **panel web** (pestaña *Endpoints*), no editando los JSON a mano.

Desde el panel también puedes **activar o desactivar** LM Studio y/o llama.cpp independientemente (pestaña *Configuración* → Proveedores locales).

---

## 🌐 Exponer a internet con Cloudflare Tunnel

Hay dos formas. La **B (con nombre/token)** es la permanente y recomendada.

### Instalar cloudflared

```bash
# Arch / CachyOS
sudo pacman -S cloudflared

# Windows / PowerShell
winget install Cloudflare.cloudflared

# En macOS
brew install cloudflare/cloudflare/cloudflared
```

## En otras distribuciones Linux

```
# En Ubuntu/Debian
# Agregar la clave de firma de Cloudflare
sudo mkdir -p --mode=0755 /usr/share/keyrings
curl -fsSL https://cloudflare.com | sudo tee /usr/share/keyrings/cloudflare-main.gpg >/dev/null

# Agregar el repositorio a tus fuentes
echo 'deb [signed-by=/usr/share/keyrings/cloudflare-main.gpg] https://cloudflare.com cloudflare main' | sudo tee /etc/apt/sources.list.d/cloudflare.list

# Actualizar e instalar
sudo apt update && sudo apt install cloudflared
```

```
#En Fedora / RHEL
# Agregar el repositorio oficial
sudo dnf config-manager --add-repo https://cloudflare.com

# Instalar el paquete
sudo dnf install cloudflared
```



### Opción A — Túnel rápido (temporal, sin cuenta)

Para pruebas. La URL cambia en cada arranque.

```bash
cloudflared tunnel --no-tls-verify --url https://localhost:3443
```

Te imprime una URL tipo `https://xxxx.trycloudflare.com`.

### Opción B — Túnel con nombre / token (permanente, dominio fijo)

Se crea desde el **dashboard de Cloudflare** (Zero Trust → Networks → Tunnels) o por CLI. En el caso de un túnel gestionado por token, el servicio corre así:

```bash
cloudflared tunnel run --token <TU_TOKEN>   # el token lo da el dashboard, NO lo subas al repo
```

En el **dashboard**, en *Public Hostname*, mapea tu dominio al gateway:

| Campo | Valor |
|-------|-------|
| Subdomain / Domain | `api.tudominio.com` |
| Service Type | **HTTPS** |
| URL | `localhost:3443` |
| TLS → **No TLS Verify** | ✅ **Activado** (obligatorio por el cert auto-firmado) |

> ⚠️ Si no activas **No TLS Verify**, Cloudflare rechaza el certificado auto-firmado del gateway y devuelve **502**.

---

## ♻️ Arranque automático (systemd)

### Gateway

El archivo `lmgateway.service` incluido (ajusta rutas/usuario si difieren):

```bash
sudo cp lmgateway.service /etc/systemd/system/lmgateway.service
sudo systemctl daemon-reload
sudo systemctl enable --now lmgateway.service
```

### Túnel

```bash
sudo cloudflared service install <TU_TOKEN>   # o el método del dashboard
```

### Comandos útiles

```bash
sudo systemctl restart lmgateway     # reiniciar tras cambiar código
sudo systemctl status lmgateway      # estado
journalctl -u lmgateway -f           # logs en vivo
```

---

## 🤖 Uso desde Warp (o cualquier cliente OpenAI)

| Campo | Valor |
|-------|-------|
| **Base URL** | `https://api.tudominio.com/v1` |
| **API Key** | **una clave `gw_...`** generada en el panel (pestaña API Keys). Es obligatoria. |
| **Model** | cualquier modelo de la lista unificada (`GET /v1/models`): local (`gemma-4-e4b-it` de LM Studio, `llama-3.2-1b` de llama.cpp) o de terceros (`deepseek-chat`) |

> El cliente añade `/chat/completions` solo — **no dupliques** `/v1` en la Base URL.

---

## 📡 Referencia de endpoints

| Método | Ruta | Auth | Descripción |
|--------|------|------|-------------|
| `GET` | `/health` | — | Estado mínimo del servidor (`{status:"ok"}`) |
| `GET` | `/api/gateway/auth-status` | — | Indica si hay un PIN configurado (`{pinSet:true/false}`) |
| `POST` | `/api/gateway/auth/login` | — | Login con Admin Token o PIN; devuelve token de sesión |
| `POST` | `/api/gateway/auth/set-pin` | Admin | Crear o cambiar el PIN de acceso al panel |
| `GET` | `/api/gateway/status` | Admin | Estado detallado (backend, LM Studio, conteos) |
| `GET` | `/v1/models` | Key/Admin | **Lista unificada** de modelos (LM Studio + todos los proveedores activos) |
| `POST` | `/v1/chat/completions` | Key/Admin | Chat OpenAI; **enruta por nombre de modelo** al proveedor dueño (soporta `stream:true`) |
| `GET` | `/api/v1/models` | Key/Admin | Modelos de LM Studio + llama.cpp (formato nativo, usado por el panel) |
| `POST` | `/api/gateway/chat/:id` | Key/Admin | Chat forzando un endpoint de terceros concreto por id |
| `POST` | `/api/v1/models/load` | Key/Admin | Cargar un modelo |
| `POST` | `/api/v1/models/unload` | Key/Admin | Descargar un modelo |
| `GET/POST/PUT/DELETE` | `/api/gateway/endpoints` | Admin | Gestionar endpoints |
| `GET/POST/DELETE` | `/api/gateway/keys` | Admin | Gestionar API keys |

**Auth**: `Key/Admin` = requiere una clave `gw_...` **o** el `ADMIN_TOKEN`. `Admin` = solo `ADMIN_TOKEN`.
Todas se envían como `Authorization: Bearer <token>`.

### Salida unificada (un solo gateway, varios proveedores)

`GET /v1/models` devuelve **todos** los modelos en una sola lista (LM Studio + llama.cpp + cada endpoint activo de DeepSeek/OpenAI/Anthropic), cada uno con su `owned_by`. En `/v1/chat/completions` solo eliges el `model` por su nombre y el gateway lo enruta al proveedor dueño:

- **Por nombre:** `"model":"deepseek-chat"` → DeepSeek; `"model":"gemma-4-e4b-it"` → LM Studio; `"model":"llama-3.2-1b"` → llama.cpp.
- **Forzar proveedor (ante nombres iguales):** prefijo `"<endpoint>/<modelo>"`, p.ej. `"model":"DeepSeek/deepseek-chat"` (acepta el nombre o el id del endpoint).
- Un modelo desconocido cae a LM Studio por defecto. El catálogo se cachea ~60 s y se refresca al editar endpoints.

### Ejemplos

```bash
# Lista unificada de modelos de todos los proveedores
curl https://api.tudominio.com/v1/models \
  -H "Authorization: Bearer gw_tuclaveaqui"

# Chat a un modelo de DeepSeek (enrutado automático por nombre)
curl -X POST https://api.tudominio.com/v1/chat/completions \
  -H "Authorization: Bearer gw_tuclaveaqui" \
  -H "Content-Type: application/json" \
  -d '{"model":"deepseek-chat","messages":[{"role":"user","content":"Hola"}]}'

# Chat a un modelo local de LM Studio
curl -X POST https://api.tudominio.com/v1/chat/completions \
  -H "Authorization: Bearer gw_tuclaveaqui" \
  -H "Content-Type: application/json" \
  -d '{"model":"gemma-4-e4b-it","messages":[{"role":"user","content":"Hola"}]}'

# Chat con streaming (SSE)
curl -N -X POST https://api.tudominio.com/v1/chat/completions \
  -H "Authorization: Bearer gw_tuclaveaqui" \
  -H "Content-Type: application/json" \
  -d '{"model":"gemma-4-e4b-it","messages":[{"role":"user","content":"Hola"}],"stream":true}'

# Gestión (solo ADMIN_TOKEN): listar API keys
curl https://api.tudominio.com/api/gateway/keys \
  -H "Authorization: Bearer $ADMIN_TOKEN"
```

---

## 🔐 Seguridad

- **La API está cerrada por defecto.** `/v1/*` y `/api/v1/*` exigen una clave `gw_...` válida (o el `ADMIN_TOKEN`); sin credencial responden `401`. La gestión de endpoints/keys y el panel web exigen el `ADMIN_TOKEN`.
- **Tres niveles de acceso:** el `ADMIN_TOKEN` (dueño: administra, consume y configura el PIN), el **PIN de 4 dígitos** (acceso rápido al panel web, hasheado con SHA-256 + salt) y las claves `gw_...` (consumidores: solo inferencia).
- El gateway **no arranca sin `ADMIN_TOKEN`**, para no quedar abierto por accidente.
- El **TLS público lo gestiona Cloudflare** (certificado válido). El cert local del gateway es auto-firmado (por eso el túnel usa *No TLS Verify*).
- **Nunca** subas `.env`, `certs/` ni `data/*.json` — ya están en `.gitignore`.
- El **token de cloudflared** vive en el servicio de systemd / dashboard, **nunca en el repo**.

---

## 🛠️ Solución de problemas

| Síntoma | Causa | Solución |
|---------|-------|----------|
| **502** al añadir endpoint local `https://localhost...` | Cert auto-firmado rechazado | Ya se aceptan hosts locales; para otros usa `PROXY_INSECURE_TLS=true` |
| **502** por el dominio Cloudflare | Falta *No TLS Verify* en el túnel | Actívalo en el Public Hostname del dashboard |
| **403 Forbidden** desde Warp | Cloudflare "Block AI bots" (user-agent IA) | Regla WAF *Skip* para tu host, o desactiva el bloqueo de bots IA |
| **404** `/v1/v1/chat/completions` | `/v1` duplicado | La Base URL del cliente **no** debe llevar `/v1` si el cliente lo añade |
| **502** `Invalid JSON` con `stream:true` | (Resuelto) faltaba soporte de streaming | Actualiza a la versión actual del gateway |

### Preguntas frecuentes — Configuración inicial

**P: El servidor no arranca y muestra "Falta ADMIN_TOKEN".**
R: El gateway exige un `ADMIN_TOKEN` en `.env`. Cópialo desde `.env.example` y genera uno con:
```bash
openssl rand -hex 32
```
Pega el resultado en la variable `ADMIN_TOKEN=` de tu `.env` y reinicia.

**P: ¿Cómo accedo al panel si nunca he creado un PIN?**
R: La primera vez que abres el panel (`https://localhost:3443`), el login te pide el `ADMIN_TOKEN` (el que configuraste en `.env`). Una vez validado, el sistema te pedirá crear un PIN de 4 dígitos. A partir de ese momento usarás el PIN para entrar.

**P: Olvidé mi PIN. ¿Cómo recupero el acceso al panel?**
R: En la pantalla de login, usa el botón "Usar Admin Token" para volver al login con `ADMIN_TOKEN`. Una vez dentro, el diálogo de creación de PIN aparecerá de nuevo para que configures uno nuevo. También puedes borrar `data/pin.json` y reiniciar el servicio para forzar la creación de un PIN nuevo.

**P: ¿Puedo cambiar mi PIN?**
R: Sí. Entra al panel con el `ADMIN_TOKEN` (usa el botón "Usar Admin Token" si estás en modo PIN). Como el PIN actual sigue siendo válido, el sistema no te lo pedirá automáticamente. Borra manualmente `data/pin.json` y reinicia el servicio; al volver a entrar con `ADMIN_TOKEN` te pedirá crear un PIN nuevo.

**P: ¿El PIN se comparte entre navegadores o dispositivos?**
R: Sí. El PIN se almacena en el servidor (`data/pin.json`), no en el navegador. Cualquier navegador o dispositivo que acceda al panel usará el mismo PIN.

**P: No me apareció el diálogo para crear el PIN después de ingresar el Admin Token.**
R: Asegúrate de que `data/pin.json` no exista. Si ya existe un PIN previo, el sistema asume que está configurado y no muestra el diálogo. Borra `data/pin.json` y reinicia el servicio (`sudo systemctl restart lmgateway`). También haz un hard refresh en el navegador (Ctrl+Shift+R) para asegurarte de tener la última versión del frontend.

---

## 📂 Estructura

```
.
├── server.js              # Servidor / proxy / conversión de formatos (~1450 líneas)
├── db.js                  # Persistencia y defaults de configuración
├── generate-certs.js      # Genera certificados auto-firmados
├── lmgateway.service      # Unidad systemd de ejemplo
├── tailwind.config.js     # Configuración de Tailwind CSS
├── public/                # Panel web (HTML/CSS/JS vanilla)
│   ├── index.html
│   ├── js/app.js
│   ├── css/
│   │   ├── custom.css
│   │   └── tailwind.css
│   └── images/            # Logos de proveedores
├── data/                  # Endpoints, API keys y PIN (ignorado, secretos)
├── certs/                 # Certificados TLS (ignorado)
└── .env                   # Configuración (ignorado)
```

---

## 📄 Licencia

Uso personal / privado.
