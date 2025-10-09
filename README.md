# Visitor Forensics Tracker

A fun side project that tracks website visitors with forensic-level detail. Think of it as a super-charged analytics system that collects way more data than Google Analytics ever could. Built this to understand visitor behavior patterns and detect suspicious activity on my personal website.

## What Does This Do?

This system collects detailed "forensic" data about each visitor to your website, including:

- **Network forensics**: IP addresses, proxy chains, connection types
- **Geolocation data**: Country, city, ISP, timezone (via IP lookup)
- **Browser fingerprinting**: Canvas, WebGL, and audio fingerprints
- **Device info**: User-agent, screen resolution, platform, timezone
- **Behavioral anomalies**: VPN detection, datacenter IPs, suspicious patterns
- **Request metadata**: Headers, referers, TLS info

All data gets stored in MongoDB with automatic cleanup after 90 days (GDPR-friendly!).

## Features

- **Deep fingerprinting** - Creates unique visitor IDs that survive IP changes
- **Anomaly detection** - Flags suspicious visitors (VPNs, bots, datacenter IPs)
- **Rate limiting** - Prevents abuse of tracking endpoint
- **Origin validation** - Only accepts requests from your domains
- **Auto-cleanup** - TTL indexes delete old data automatically
- **Backup logging** - Can log to files if database fails

## Tech Stack

- **Backend**: Node.js + Express
- **Database**: MongoDB (with Mongoose)
- **Geolocation**: IPStack API (free tier works fine)
- **Rate Limiting**: express-rate-limit
- **Fingerprinting**: Custom crypto-based hashing

## Installation

### Prerequisites

- Node.js 18+ 
- MongoDB (local or Atlas)
- IPStack API key (get free one at [ipstack.com](https://ipstack.com))

### Setup

1. **Clone the repository**

```bash
git clone https://github.com/yourusername/visitor-forensics-tracker.git
cd visitor-forensics-tracker
```

2. **Install dependencies**

```bash
npm install
```

3. **Configure environment variables**

Copy `.env.example` to `.env` and fill in your values:

```bash
cp .env.example .env
```

Edit `.env`:

```env
PORT=3000
MONGODB_URI=mongodb://localhost:27017/visitor-forensics
IPSTACK_API_KEY=your_actual_api_key_here
ALLOWED_ORIGINS=https://yourdomain.com,https://www.yourdomain.com
```

4. **Start MongoDB** (if running locally)

```bash
# macOS (with Homebrew)
brew services start mongodb-community

# Linux (systemd)
sudo systemctl start mongod

# Or use MongoDB Atlas (cloud)
```

5. **Run the server**

```bash
# Development mode (with auto-restart)
npm run dev

# Production mode
npm start
```

The server will start on `http://localhost:3000`

## Usage

### Backend API

The server exposes one main endpoint:

```
POST /api/track
```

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

**Response:**

```json
{
  "success": true,
  "timestamp": "2025-10-09T12:00:00.000Z"
}
```

### Frontend Integration

Check out `examples/tracking-example.html` for a complete working example.

Basic integration:

```html
<script>
  // Collect browser fingerprints
  const forensicData = {
    sessionId: generateSessionId(),
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    timezoneOffset: new Date().getTimezoneOffset(),
    screenResolution: `${window.screen.width}x${window.screen.height}`,
    platform: navigator.platform,
    canvasFingerprint: getCanvasFingerprint(),
    webglFingerprint: getWebGLFingerprint(),
    audioFingerprint: getAudioFingerprint(),
    clientTimestamp: new Date().toISOString(),
  };

  // Send to tracking endpoint
  fetch("https://your-api.com/api/track", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(forensicData),
  });
</script>
```

See the example file for complete implementations of the fingerprinting functions.

## Data Structure

### VisitorLog Collection

Each visitor creates a document with:

```javascript
{
  fingerprint: "sha256-hash",
  sessionId: "session-id",
  network: {
    clientIP: "203.0.113.1",
    proxyChain: ["proxy1", "proxy2"],
    connectionType: "cloudflare"
  },
  location: {
    country: "US",
    city: "New York",
    timezone: "America/New_York",
    isp: "Comcast",
    // ... more geo data
  },
  client: {
    userAgent: "Mozilla/5.0...",
    browser: "Chrome",
    os: "macOS",
    timezone: "America/New_York",
    screenResolution: "1920x1080"
  },
  anomalies: [ObjectId, ObjectId], // References to Anomaly docs
  timestamps: {
    serverReceived: ISODate,
    clientReported: ISODate
  }
  // ... and more
}
```

### Anomaly Collection

Suspicious patterns get logged separately:

```javascript
{
  type: "TIMEZONE_MISMATCH",
  severity: "MEDIUM",
  details: "Client: America/New_York, IP: Europe/London",
  detectedAt: ISODate
}
```

**Anomaly types detected:**
- `TIMEZONE_MISMATCH` - VPN/proxy usage (timezone doesn't match IP)
- `DATACENTER_IP` - Request from hosting provider instead of ISP
- `MISSING_SEC_HEADERS` - Possible bot (missing browser security headers)
- `SUSPICIOUS_USER_AGENT` - Weird or missing user-agent string
- `MULTIPLE_PROXIES` - Too many proxy hops
- `MISSING_REFERER` - Direct access to non-landing pages

## Security Features

### Rate Limiting

- 50 requests per 15 minutes per IP
- Customizable via `security_middleware.js`

### Origin Validation

- Only accepts requests from whitelisted domains
- Configurable in `.env` (`ALLOWED_ORIGINS`)

### Input Sanitization

- Removes potentially dangerous characters
- Limits string lengths to prevent abuse

### Data Retention

- Auto-deletes records after 90 days (GDPR compliance)
- Configurable in `visitor_model.js` TTL index

## Testing

Try the example page:

```bash
# Start the server
npm start

# Open the example in your browser
open examples/tracking-example.html
# Or on Linux: xdg-open examples/tracking-example.html
```

Update the `API_ENDPOINT` in the HTML file to point to your server.

## Project Structure

```
visitor-forensics-tracker/
├── src/
│   ├── index.js                    # Main server entry point
│   ├── controllers/
│   │   └── visitor_controller.js   # Request handlers
│   ├── services/
│   │   ├── forensic_service.js     # Main forensic data collection
│   │   └── geolocation_service.js  # IP geolocation lookup
│   ├── models/
│   │   ├── visitor_model.js        # MongoDB visitor schema
│   │   └── anomaly_model.js        # MongoDB anomaly schema
│   ├── utils/
│   │   ├── fingerprint_util.js     # Fingerprint generation
│   │   └── ip_util.js              # IP extraction & parsing
│   └── middleware/
│       └── security_middleware.js  # Rate limiting & validation
├── examples/
│   └── tracking-example.html       # Frontend integration example
├── .env.example                    # Environment variables template
├── .gitignore
├── package.json
└── README.md
```

## What I Learned

Building this was a fun dive into:

- **Browser fingerprinting techniques** - Canvas, WebGL, and audio fingerprinting are surprisingly unique
- **Network forensics** - Understanding proxy chains, IP headers, and TLS handshakes
- **MongoDB indexes** - Especially TTL indexes for auto-cleanup
- **Rate limiting strategies** - Balancing security with user experience
- **Privacy concerns** - Why GDPR exists and why it's important

### Limitations

- **Not foolproof**: Determined attackers can evade detection
- **API costs**: Free tier of geolocation APIs is limited (usually 1000-10,000 requests/month)
- **Performance**: Fingerprinting on frontend adds ~500ms page load time
- **Privacy concerns**: Some users will (rightfully) be uncomfortable with this level of tracking


## TODO / Future Ideas

- [ ] Add machine learning for bot detection
- [ ] Create a dashboard to visualize visitor data
- [ ] Add webhook notifications for high-severity anomalies
- [ ] Support for multiple geolocation API providers (fallback)
- [ ] Implement IP reputation scoring
- [ ] Add device fingerprint stability tracking
- [ ] Create automated reports (daily/weekly summaries)

##  License

MIT License 
