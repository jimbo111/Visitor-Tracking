import mongoose from "mongoose";
import dotenv from "dotenv";
import crypto from "crypto";
import VisitorLog from "../models/visitor_model.js";
import Anomaly from "../models/anomaly_model.js";

dotenv.config();

const connectDB = async () => {
  try {
    const mongoURI =
      process.env.MONGODB_URI || "mongodb://localhost:27017/visitor-forensics";
    await mongoose.connect(mongoURI);
    console.log("Connected to MongoDB");
  } catch (error) {
    console.error("MongoDB connection error:", error.message);
    process.exit(1);
  }
};

// Sample data pools
const countries = [
  { code: "US", name: "United States", cities: ["New York", "Los Angeles", "Chicago", "Houston"], timezone: "America/New_York" },
  { code: "GB", name: "United Kingdom", cities: ["London", "Manchester", "Birmingham", "Leeds"], timezone: "Europe/London" },
  { code: "KR", name: "South Korea", cities: ["Seoul", "Busan", "Incheon", "Daegu"], timezone: "Asia/Seoul" },
  { code: "JP", name: "Japan", cities: ["Tokyo", "Osaka", "Kyoto", "Nagoya"], timezone: "Asia/Tokyo" },
  { code: "DE", name: "Germany", cities: ["Berlin", "Munich", "Hamburg", "Frankfurt"], timezone: "Europe/Berlin" },
  { code: "CA", name: "Canada", cities: ["Toronto", "Vancouver", "Montreal", "Calgary"], timezone: "America/Toronto" },
];

const browsers = ["Chrome", "Firefox", "Safari", "Edge"];
const devices = ["Desktop", "Mobile", "Tablet"];
const oses = ["Windows", "macOS", "Linux", "iOS", "Android"];
const connectionTypes = ["direct", "proxy", "cloudflare", "nginx_proxy"];
const screenResolutions = ["1920x1080", "1366x768", "2560x1440", "1440x900", "375x812", "414x896"];

const anomalyPool = [
  { type: "TIMEZONE_MISMATCH", severity: "MEDIUM", details: "Client timezone differs from IP geolocation timezone" },
  { type: "DATACENTER_IP", severity: "HIGH", details: "IP belongs to a datacenter or hosting provider" },
  { type: "MISSING_SEC_HEADERS", severity: "MEDIUM", details: "Missing browser security headers" },
  { type: "SUSPICIOUS_USER_AGENT", severity: "HIGH", details: "Unusual or missing User-Agent" },
  { type: "MULTIPLE_PROXIES", severity: "HIGH", details: "3 proxy hops detected" },
  { type: "MISSING_REFERER", severity: "LOW", details: "No referer header present" },
];

const pick = (arr) => arr[Math.floor(Math.random() * arr.length)];

const generateRandomIP = () =>
  `${Math.floor(Math.random() * 223) + 1}.${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}`;

const generateFingerprint = () => crypto.randomBytes(32).toString("hex");

const generateVisitor = (timestamp, country, includeAnomaly) => {
  const city = pick(country.cities);
  const ip = generateRandomIP();
  const connType = pick(connectionTypes);
  const browser = pick(browsers);
  const os = pick(oses);
  const device = pick(devices);
  const resolution = pick(screenResolutions);

  const visitorData = {
    fingerprint: generateFingerprint(),
    sessionId: Date.now().toString(36) + Math.random().toString(36).substring(2, 11),

    network: {
      clientIP: ip,
      proxyChain: connType === "proxy" ? [generateRandomIP()] : [],
      forwardedFor: connType === "proxy" ? `${ip}, ${generateRandomIP()}` : null,
      realIP: connType === "nginx_proxy" ? ip : null,
      connectionType: connType,
    },

    location: {
      country: country.code,
      countryName: country.name,
      region: "Unknown",
      city: city,
      latitude: (Math.random() * 180 - 90).toFixed(4),
      longitude: (Math.random() * 360 - 180).toFixed(4),
      timezone: country.timezone,
      isp: "Sample ISP",
      asn: `AS${Math.floor(Math.random() * 90000) + 10000}`,
      connectionType: null,
    },

    client: {
      userAgent: `Mozilla/5.0 (${os}) AppleWebKit/537.36 ${browser}/120.0`,
      browser: browser,
      os: os,
      device: device,
      language: "en-US,en;q=0.9",
      timezone: country.timezone,
      timezoneOffset: Math.floor(Math.random() * 24) * 60 - 720,
      screenResolution: resolution,
      platform: os,
    },

    request: {
      method: "POST",
      path: "/api/track",
      queryParams: "{}",
      referer: Math.random() > 0.3 ? "https://example.com" : null,
      origin: "https://example.com",
      host: "localhost:3000",
      protocol: "http",
      secFetchSite: Math.random() > 0.2 ? "cross-site" : null,
      secFetchMode: Math.random() > 0.2 ? "cors" : null,
      secFetchDest: Math.random() > 0.2 ? "empty" : null,
    },

    connection: {
      encrypted: false,
      tlsVersion: null,
      cipher: null,
    },

    behavior: {
      canvasFingerprint: generateFingerprint(),
      webglFingerprint: `Vendor~Renderer-${Math.floor(Math.random() * 100)}`,
      audioFingerprint: String(Math.floor(Math.random() * 2048)),
    },

    anomalies: [],

    timing: {
      serverReceived: timestamp,
      serverReceivedUnix: timestamp.getTime(),
      clientReported: new Date(timestamp.getTime() - Math.floor(Math.random() * 1000)),
    },

    requestSignature: generateFingerprint(),
  };

  // Build anomaly documents to insert alongside
  const anomalyDocs = [];
  if (includeAnomaly) {
    const count = Math.floor(Math.random() * 2) + 1;
    const shuffled = [...anomalyPool].sort(() => 0.5 - Math.random());
    for (let i = 0; i < count; i++) {
      anomalyDocs.push({
        type: shuffled[i].type,
        severity: shuffled[i].severity,
        details: shuffled[i].details,
        detectedAt: timestamp,
      });
    }
  }

  return { visitorData, anomalyDocs };
};

const generateTestData = async (count = 20, anomalyPercentage = 0.3) => {
  console.log(`\nGenerating ${count} test visitors...`);
  console.log(`~${Math.floor(count * anomalyPercentage)} will have anomalies\n`);

  let anomalyTotal = 0;

  for (let i = 0; i < count; i++) {
    const daysAgo = Math.floor(Math.random() * 30);
    const timestamp = new Date();
    timestamp.setDate(timestamp.getDate() - daysAgo);
    timestamp.setHours(Math.floor(Math.random() * 24));
    timestamp.setMinutes(Math.floor(Math.random() * 60));

    const country = pick(countries);
    const includeAnomaly = Math.random() < anomalyPercentage;
    const { visitorData, anomalyDocs } = generateVisitor(timestamp, country, includeAnomaly);

    // Insert anomalies first, then visitor with references
    if (anomalyDocs.length > 0) {
      const created = await Anomaly.insertMany(anomalyDocs);
      visitorData.anomalies = created.map((a) => a._id);
      anomalyTotal += created.length;
    }

    await VisitorLog.create(visitorData);

    const status = includeAnomaly ? "!" : "+";
    console.log(
      `${status} Visitor ${i + 1}/${count}: ${visitorData.location.city}, ${visitorData.location.countryName} | ${visitorData.client.device} | ${visitorData.network.clientIP}`
    );
  }

  console.log("\nTest data generation complete!");
  console.log(`\nGenerated:`);
  console.log(`  ${count} visitors`);
  console.log(`  ${anomalyTotal} anomalies`);
  console.log(`\nRun 'npm run db:view' to see the data\n`);
};

// Main
const start = async () => {
  await connectDB();

  const count = parseInt(process.argv[2]) || 20;
  const anomalyPercentage = parseFloat(process.argv[3]) || 0.3;

  await generateTestData(count, anomalyPercentage);

  await mongoose.connection.close();
  process.exit(0);
};

start().catch((error) => {
  console.error("Error:", error.message);
  process.exit(1);
});
