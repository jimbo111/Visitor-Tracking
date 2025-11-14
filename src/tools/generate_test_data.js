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
    console.log("✓ Connected to MongoDB");
  } catch (error) {
    console.error("✗ MongoDB connection error:", error.message);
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

const browsers = [
  { name: "Chrome", version: "120.0.0.0" },
  { name: "Firefox", version: "121.0" },
  { name: "Safari", version: "17.2" },
  { name: "Edge", version: "120.0.0.0" },
];

const devices = ["Desktop", "Mobile", "Tablet"];
const oses = [
  { name: "Windows", version: "10" },
  { name: "macOS", version: "14.2" },
  { name: "Linux", version: "Ubuntu 22.04" },
  { name: "iOS", version: "17.2" },
  { name: "Android", version: "14" },
];

const connectionTypes = ["direct", "proxy", "cloudflare"];

const anomalyTypes = [
  { type: "TIMEZONE_MISMATCH", severity: "MEDIUM", details: "Client timezone differs from IP geolocation timezone" },
  { type: "DATACENTER_IP", severity: "HIGH", details: "IP belongs to a datacenter or hosting provider" },
  { type: "MISSING_SEC_HEADERS", severity: "LOW", details: "Security headers missing from request" },
  { type: "SUSPICIOUS_USER_AGENT", severity: "MEDIUM", details: "User agent indicates automation or scraping tool" },
];

const generateRandomIP = () => {
  return `${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`;
};

const generateFingerprint = () => {
  return crypto.randomBytes(32).toString("hex");
};

const generateVisitor = async (includeAnomaly = false) => {
  const country = countries[Math.floor(Math.random() * countries.length)];
  const browser = browsers[Math.floor(Math.random() * browsers.length)];
  const device = devices[Math.floor(Math.random() * devices.length)];
  const os = oses[Math.floor(Math.random() * oses.length)];
  const city = country.cities[Math.floor(Math.random() * country.cities.length)];
  const ip = generateRandomIP();
  const connectionType = connectionTypes[Math.floor(Math.random() * connectionTypes.length)];

  // Random date in the last 30 days
  const daysAgo = Math.floor(Math.random() * 30);
  const timestamp = new Date();
  timestamp.setDate(timestamp.getDate() - daysAgo);
  timestamp.setHours(Math.floor(Math.random() * 24));
  timestamp.setMinutes(Math.floor(Math.random() * 60));

  const visitorData = {
    network: {
      clientIP: ip,
      connectionType: connectionType,
      proxyChain: connectionType === "proxy" ? [ip, generateRandomIP()] : [],
      headers: {
        userAgent: `Mozilla/5.0 (${os.name}) ${browser.name}/${browser.version}`,
        acceptLanguage: "en-US,en;q=0.9",
        referer: Math.random() > 0.3 ? "https://google.com" : null,
      },
    },
    location: {
      country: country.code,
      countryName: country.name,
      city: city,
      region: "Unknown",
      timezone: country.timezone,
      isp: "Sample ISP",
      asn: `AS${Math.floor(Math.random() * 90000) + 10000}`,
    },
    client: {
      browser: browser.name,
      browserVersion: browser.version,
      os: os.name,
      osVersion: os.version,
      device: device,
      timezone: country.timezone,
      language: "en-US",
      screenResolution: "1920x1080",
      colorDepth: 24,
      platform: os.name,
    },
    fingerprints: {
      composite: generateFingerprint(),
      canvas: generateFingerprint(),
      webgl: generateFingerprint(),
      audio: generateFingerprint(),
    },
    timestamps: {
      clientSent: timestamp,
      serverReceived: timestamp,
    },
    behavioral: {
      mouseMovements: Math.floor(Math.random() * 100),
      keystrokes: Math.floor(Math.random() * 50),
      scrollDepth: Math.floor(Math.random() * 100),
      timeOnPage: Math.floor(Math.random() * 300),
    },
    integrity: {
      requestSignature: crypto.randomBytes(32).toString("hex"),
      dataComplete: true,
    },
    anomalies: [],
  };

  // Add anomaly if requested
  if (includeAnomaly) {
    const anomalyData = anomalyTypes[Math.floor(Math.random() * anomalyTypes.length)];
    const anomaly = new Anomaly({
      type: anomalyData.type,
      severity: anomalyData.severity,
      details: anomalyData.details,
      relatedIP: ip,
      detectedAt: timestamp,
    });
    await anomaly.save();
    visitorData.anomalies.push(anomaly._id);
  }

  return visitorData;
};

const generateTestData = async (count = 20, anomalyPercentage = 0.3) => {
  console.log(`\nGenerating ${count} test visitors...`);
  console.log(`${Math.floor(count * anomalyPercentage)} will have anomalies\n`);

  const visitors = [];

  for (let i = 0; i < count; i++) {
    const includeAnomaly = Math.random() < anomalyPercentage;
    const visitorData = await generateVisitor(includeAnomaly);
    const visitor = new VisitorLog(visitorData);
    await visitor.save();
    visitors.push(visitor);

    const status = includeAnomaly ? "⚠" : "✓";
    console.log(
      `${status} Visitor ${i + 1}/${count}: ${visitorData.location.city}, ${visitorData.location.countryName} | ${visitorData.client.device} | ${visitorData.network.clientIP}`
    );
  }

  console.log("\n✓ Test data generation complete!");
  console.log(`\nGenerated:`);
  console.log(`  • ${visitors.length} visitors`);
  console.log(`  • ${await Anomaly.countDocuments()} anomalies`);
  console.log(`\nRun 'npm run db:view' to see the data\n`);
};

// Main
const start = async () => {
  await connectDB();

  // Get count from command line or default to 20
  const count = parseInt(process.argv[2]) || 20;
  const anomalyPercentage = parseFloat(process.argv[3]) || 0.3;

  await generateTestData(count, anomalyPercentage);

  await mongoose.connection.close();
  process.exit(0);
};

start().catch((error) => {
  console.error("✗ Error:", error.message);
  process.exit(1);
});
