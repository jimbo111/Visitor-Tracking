# Visitor Forensics Tracker

Forensic-level visitor analytics system that collects detailed behavioral, network, and device data about website visitors. Features browser fingerprinting, anomaly detection, geolocation enrichment, and GDPR-compliant auto-cleanup.

## Quickstart

```bash
git clone https://github.com/jimbo111/Visitor-Tracking.git
cd visitor-forensics-tracker
npm install
cp .env.example .env   # fill in MONGODB_URI, IPSTACK_API_KEY, ALLOWED_ORIGINS
npm run dev             # http://localhost:3000
```

**Requirements:** Node.js 18+ | MongoDB (local or Atlas) | IPStack API key ([free tier](https://ipstack.com))

## Tech Stack

| Layer | Technology |
|-------|-----------|
| Runtime | Node.js (ES Modules) |
| Framework | Express 4.18 |
| Database | MongoDB 8.0 (Mongoose ODM) |
| Geolocation | IPStack API (in-memory cache, 1hr TTL) |
| Security | express-rate-limit, CORS, HMAC-SHA256 signatures |
| HTTP Client | axios 1.6 |

## Architecture

```
Browser Client
    ↓ fingerprint.js (canvas, WebGL, audio)
POST /api/track {sessionId, fingerprints, timezone, screen, platform}
    ↓
[Middleware Chain]
├─ rateLimiter (50 req/15min per IP)
├─ validateOrigin (whitelist check)
└─ sanitizeInput (field whitelist, length limits, dangerous char removal)
    ↓
ForensicService.collectForensicData()
├─ IP extraction (Cloudflare → nginx → X-Forwarded-For → direct)
├─ IPStack geolocation lookup (cached)
├─ SHA-256 composite fingerprint generation
├─ User-Agent parsing (browser, OS, device)
├─ Anomaly detection (6 rule-based checks)
└─ HMAC-SHA256 request signature
    ↓
MongoDB (transactional if replica set, fallback otherwise)
├─ Anomaly documents (if detected)
└─ VisitorLog with ObjectId refs to anomalies
    ↓
TTL indexes auto-delete after 90 days
```

Response is returned immediately (fire-and-forget storage pattern).

## Anomaly Detection

Six rule-based anomaly types, evaluated in-memory with no DB queries:

| Type | Severity | Trigger |
|------|----------|---------|
| `TIMEZONE_MISMATCH` | MEDIUM | Client timezone differs from IP geolocation timezone (VPN/proxy indicator) |
| `DATACENTER_IP` | HIGH | IP belongs to hosting provider or datacenter, not residential ISP |
| `MISSING_SEC_HEADERS` | MEDIUM | Missing `sec-fetch-site` header (automated request, not a real browser) |
| `SUSPICIOUS_USER_AGENT` | HIGH | UA missing, < 20 chars, or doesn't contain "Mozilla" |
| `MULTIPLE_PROXIES` | HIGH | More than 2 proxy hops detected in forwarding chain |
| `MISSING_REFERER` | LOW | No referrer header (direct access or scripted request) |

## Browser Fingerprinting

Three-layer client-side fingerprinting (see `src/example/tracking-example.html`):

- **Canvas** — renders text + shapes on 2D canvas, converts to Data URI; varies by GPU/driver/OS
- **WebGL** — queries `WEBGL_debug_renderer_info` for GPU vendor + renderer string
- **Audio** — creates AudioContext with oscillator + analyser, returns `frequencyBinCount`

Server-side composite fingerprint: SHA-256 hash of IP + UA + language + encoding + screen + timezone + platform + canvas + WebGL.

A browser-only fingerprint (excluding IP) is also generated to track devices across network changes.

## API

### `POST /api/track`

**Request body:**
```json
{
  "sessionId": "unique-session-id",
  "timezone": "America/New_York",
  "timezoneOffset": 240,
  "screenResolution": "1920x1080",
  "platform": "MacIntel",
  "canvasFingerprint": "data:image/png;base64...",
  "webglFingerprint": "NVIDIA Corporation~NVIDIA GeForce RTX 3080",
  "audioFingerprint": "124",
  "clientTimestamp": "2025-10-09T12:00:00.000Z"
}
```

**Response (always 200):**
```json
{
  "success": true,
  "timestamp": "2025-10-09T12:00:00.000Z"
}
```

### `GET /`

Health check returning `{ status: "online", version: "1.0.0" }`.

## MongoDB Schemas

### VisitorLog

```
fingerprint         SHA-256 composite hash (indexed)
sessionId           Browser session ID (indexed)
network.clientIP    Real client IP, proxy-aware (indexed)
network.proxyChain  Array of proxy IPs
network.connectionType  "direct" | "proxy" | "cloudflare" | "nginx_proxy"
location.*          Country, city, region, lat/lng, timezone, ISP, ASN
client.*            UA, browser, OS, device, language, timezone, screen, platform
request.*           Method, path, referer, origin, sec-fetch-* headers
connection.*        TLS version, cipher, encrypted flag
behavior.*          Canvas, WebGL, audio fingerprints
anomalies           [ObjectId] refs to Anomaly docs
timing.serverReceived  Server timestamp (indexed, TTL: 90 days)
requestSignature    HMAC-SHA256 integrity hash
```

**Indexes:** compound (clientIP + serverReceived), compound (fingerprint + serverReceived), country, TTL (90-day auto-delete).

### Anomaly

```
type        Enum: TIMEZONE_MISMATCH | DATACENTER_IP | MISSING_SEC_HEADERS | SUSPICIOUS_USER_AGENT | MULTIPLE_PROXIES | MISSING_REFERER
severity    Enum: LOW | MEDIUM | HIGH | CRITICAL
details     Human-readable explanation
detectedAt  Timestamp (TTL: 90 days)
```

## Security

- **Rate limiting** — 50 requests per 15 minutes per IP (express-rate-limit)
- **Origin validation** — whitelist via `ALLOWED_ORIGINS`; Origin header required in production
- **Input sanitization** — field whitelist, per-field length limits (128–10,000 chars), dangerous character removal (`< > " ' \``)
- **Request signatures** — HMAC-SHA256 from IP + UA + path + timestamp for integrity verification
- **GDPR compliance** — TTL indexes auto-delete all data after 90 days
- **Proxy detection** — priority chain: `CF-Connecting-IP` → `X-Real-IP` → `X-Forwarded-For`; IPv6 normalization

## Geolocation

IPStack API integration with bounded in-memory cache:

- 10,000 max entries, 1-hour TTL, hourly cleanup cycle
- Private/localhost IPs return `null` without API call
- Failed lookups cached as `null` to avoid wasting quota
- 5-second request timeout

## CLI Tools

```bash
npm run db:view           # Interactive database viewer (recent visitors, stats, search by IP, anomalies)
npm run test:connection   # Test MongoDB connectivity
node src/tools/generate_test_data.js  # Generate sample visitor data
```

**Database viewer menu:** view recent visitors, filter by country/device/anomalies, view statistics, search by IP, query by date range.

## Repository Structure

```
visitor-forensics-tracker/
├── src/
│   ├── index.js                    # Express app, routes, DB connection, graceful shutdown
│   ├── controller/
│   │   └── visitor_controller.js   # Request handler (fire-and-forget pattern)
│   ├── services/
│   │   ├── forensic_service.js     # Core: data collection, anomaly detection, storage
│   │   └── geolocation_service.js  # IPStack wrapper with bounded cache
│   ├── models/
│   │   ├── visitor_model.js        # VisitorLog schema + indexes + TTL
│   │   └── anomaly_model.js        # Anomaly schema + TTL
│   ├── utils/
│   │   ├── fingerprint_util.js     # SHA-256 composite + browser-only fingerprints
│   │   └── ip_util.js              # Proxy-aware IP extraction, normalization, anonymization
│   ├── middleware/
│   │   └── security_middleware.js  # Rate limiting, origin validation, input sanitization
│   ├── example/
│   │   └── tracking-example.html   # Frontend integration demo
│   └── tools/
│       ├── db_viewer.js            # Interactive CLI database browser
│       ├── test_connection.js      # MongoDB connectivity test
│       └── generate_test_data.js   # Sample data generator
├── .env.example
├── package.json
└── LICENSE                         # MIT
```

## Environment Variables

```env
PORT=3000
NODE_ENV=development
MONGODB_URI=mongodb://localhost:27017/visitor-forensics
IPSTACK_API_KEY=your_api_key_here
ALLOWED_ORIGINS=https://yourdomain.com,https://www.yourdomain.com
SIGNATURE_SECRET=your_hmac_secret_here
TRUSTED_IPS=                          # optional, bypass rate limiting
```

## Frontend Integration

```html
<script>
  const forensicData = {
    sessionId: crypto.randomUUID(),
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    timezoneOffset: new Date().getTimezoneOffset(),
    screenResolution: `${screen.width}x${screen.height}`,
    platform: navigator.platform,
    canvasFingerprint: getCanvasFingerprint(),
    webglFingerprint: getWebGLFingerprint(),
    audioFingerprint: getAudioFingerprint(),
    clientTimestamp: new Date().toISOString(),
  };

  fetch("https://your-api.com/api/track", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(forensicData),
  });
</script>
```

See `src/example/tracking-example.html` for complete fingerprinting function implementations.

## Limitations

- **Not foolproof** — determined attackers can randomize canvas, spoof UA, chain VPNs
- **API costs** — IPStack free tier is 100 requests/month
- **Client overhead** — fingerprinting adds ~500ms page load time
- **Rule-based detection** — no ML; simple heuristic anomaly checks

## License

MIT
