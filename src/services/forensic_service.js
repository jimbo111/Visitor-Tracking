import geolocationService from "./geolocation_service.js";
import fingerprintUtil from "../utils/fingerprint_util.js";
import ipUtil from "../utils/ip_util.js";
import VisitorLog from "../models/visitor_model.js";
import Anomaly from "../models/anomaly_model.js";
import crypto from "crypto";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { dirname } from "path";

// For __dirname equivalent in ES modules
const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

class ForensicService {
  /**
   * Collect all forensic-relevant data from request
   */
  async collectForensicData(req) {
    const timestamp = new Date();

    // Extract IP (handle proxies correctly)
    const ipData = ipUtil.extractIPData(req);

    // Get geolocation data
    const locationData = await geolocationService.getLocation(ipData.clientIP);

    // Generate unique fingerprint
    const fingerprint = fingerprintUtil.generateFingerprint(
      req,
      ipData.clientIP
    );

    // Parse User-Agent
    const uaData = this.parseUserAgent(req.headers["user-agent"]);

    // Detect anomalies
    const anomalies = this.detectAnomalies(req, locationData, ipData);

    // Assemble forensic profile
    const forensicProfile = {
      // Unique identifiers for tracking
      fingerprint: fingerprint,
      sessionId: req.body?.sessionId || null,

      // Critical network forensics
      network: {
        clientIP: ipData.clientIP,
        proxyChain: ipData.proxyChain,
        forwardedFor: ipData.forwardedFor,
        realIP: ipData.realIP,
        connectionType: ipData.connectionType,
      },

      // Geolocation (for attribution)
      location: locationData
        ? {
            country: locationData.country_code,
            countryName: locationData.country_name,
            region: locationData.region,
            city: locationData.city,
            latitude: locationData.latitude,
            longitude: locationData.longitude,
            timezone: locationData.timezone,
            isp: locationData.org,
            asn: locationData.asn,
            connectionType: locationData.connection_type,
          }
        : null,

      // Browser/device forensics
      client: {
        userAgent: req.headers["user-agent"],
        browser: uaData.browser,
        os: uaData.os,
        device: uaData.device,
        language: req.headers["accept-language"],

        // Client-reported data (from frontend)
        timezone: req.body?.timezone,
        timezoneOffset: req.body?.timezoneOffset,
        screenResolution: req.body?.screenResolution,
        platform: req.body?.platform,
      },

      // Request forensics
      request: {
        method: req.method,
        path: req.path,
        queryParams: req.query,
        referer: req.headers["referer"] || req.headers["referrer"],
        origin: req.headers["origin"],
        host: req.headers["host"],
        protocol: req.protocol,

        // Security headers (hard to spoof)
        secFetchSite: req.headers["sec-fetch-site"],
        secFetchMode: req.headers["sec-fetch-mode"],
        secFetchDest: req.headers["sec-fetch-dest"],
      },

      // TLS/Connection forensics
      connection: {
        encrypted: req.secure,
        tlsVersion: req.connection?.encrypted
          ? req.connection.getCipher()?.version
          : null,
        cipher: req.connection?.encrypted
          ? req.connection.getCipher()?.name
          : null,
      },

      // Behavioral fingerprints (from frontend)
      behavior: {
        canvasFingerprint: req.body?.canvasFingerprint,
        webglFingerprint: req.body?.webglFingerprint,
        audioFingerprint: req.body?.audioFingerprint,
      },

      // Anomaly detection flags (will be saved as separate documents)
      anomalies: anomalies,

      // Timestamps (critical for forensics)
      timestamps: {
        serverReceived: timestamp.toISOString(),
        serverReceivedUnix: timestamp.getTime(),
        clientReported: req.body?.clientTimestamp,
      },

      // Request signature (for integrity)
      requestSignature: this.generateRequestSignature(
        req,
        ipData.clientIP,
        timestamp
      ),
    };

    return forensicProfile;
  }

  /**
   * Store forensic data in database
   * Creates Anomaly documents first, then VisitorLog with references
   */
  async storeForensicData(forensicData) {
    try {
      const anomalyIds = [];

      // Create Anomaly documents if any exist
      if (forensicData.anomalies && forensicData.anomalies.length > 0) {
        const createdAnomalies = await Anomaly.insertMany(
          forensicData.anomalies
        );
        anomalyIds.push(...createdAnomalies.map((a) => a._id));
      }

      // Replace anomalies array with ObjectId references
      const visitorData = {
        ...forensicData,
        anomalies: anomalyIds,
      };

      // Create VisitorLog with anomaly references
      await VisitorLog.create(visitorData);

      // Also log to file for redundancy (in case DB is compromised)
      // this.logToFile(forensicData);

      return true;
    } catch (error) {
      console.error("Failed to store forensic data:", error);
      // Always log to file as backup
      // this.logToFile(forensicData);
      throw error;
    }
  }

  /**
   * Parse User-Agent string
   */
  parseUserAgent(userAgent) {
    // Simple parsing (use ua-parser-js in production)
    if (!userAgent) return { browser: null, os: null, device: null };

    return {
      raw: userAgent,
      browser: this.extractBrowser(userAgent),
      os: this.extractOS(userAgent),
      device: this.extractDevice(userAgent),
    };
  }

  extractBrowser(ua) {
    if (ua.includes("Chrome")) return "Chrome";
    if (ua.includes("Firefox")) return "Firefox";
    if (ua.includes("Safari") && !ua.includes("Chrome")) return "Safari";
    if (ua.includes("Edge")) return "Edge";
    return "Unknown";
  }

  extractOS(ua) {
    if (ua.includes("Windows")) return "Windows";
    if (ua.includes("Mac OS")) return "macOS";
    if (ua.includes("Linux")) return "Linux";
    if (ua.includes("Android")) return "Android";
    if (ua.includes("iOS")) return "iOS";
    return "Unknown";
  }

  extractDevice(ua) {
    if (ua.includes("Mobile")) return "Mobile";
    if (ua.includes("Tablet")) return "Tablet";
    return "Desktop";
  }

  /**
   * Detect suspicious anomalies
   */
  detectAnomalies(req, locationData, ipData) {
    const anomalies = [];

    // Timezone mismatch (VPN/proxy indicator)
    if (req.body?.timezone && locationData?.timezone) {
      if (req.body.timezone !== locationData.timezone) {
        anomalies.push({
          type: "TIMEZONE_MISMATCH",
          severity: "MEDIUM",
          details: `Client: ${req.body.timezone}, IP: ${locationData.timezone}`,
        });
      }
    }

    // Datacenter IP (non-residential)
    if (
      locationData?.connection_type === "hosting" ||
      locationData?.connection_type === "datacenter"
    ) {
      anomalies.push({
        type: "DATACENTER_IP",
        severity: "HIGH",
        details: "Request from datacenter/hosting IP",
      });
    }

    // Missing security headers (might be scripted request)
    if (!req.headers["sec-fetch-site"]) {
      anomalies.push({
        type: "MISSING_SEC_HEADERS",
        severity: "MEDIUM",
        details: "Missing browser security headers",
      });
    }

    // Suspicious User-Agent
    const ua = req.headers["user-agent"];
    if (!ua || ua.length < 20 || !ua.includes("Mozilla")) {
      anomalies.push({
        type: "SUSPICIOUS_USER_AGENT",
        severity: "HIGH",
        details: "Unusual or missing User-Agent",
      });
    }

    // Multiple proxy hops
    if (ipData.proxyChain && ipData.proxyChain.length > 2) {
      anomalies.push({
        type: "MULTIPLE_PROXIES",
        severity: "HIGH",
        details: `${ipData.proxyChain.length} proxy hops detected`,
      });
    }

    // Missing referer on non-direct access
    if (!req.headers["referer"] && req.path !== "/api/track") {
      anomalies.push({
        type: "MISSING_REFERER",
        severity: "LOW",
        details: "Direct access to non-landing page",
      });
    }

    return anomalies;
  }

  /**
   * Generate request signature for integrity verification
   */
  generateRequestSignature(req, ip, timestamp) {
    const dataToSign = [
      ip,
      req.headers["user-agent"],
      req.path,
      timestamp.getTime(),
    ].join("|");

    return crypto.createHash("sha256").update(dataToSign).digest("hex");
  }

  /**
   * Log to file for backup/audit trail
   */
  logToFile(forensicData) {
    const logDir = path.join(__dirname, "../../logs/forensic");
    const logFile = path.join(
      logDir,
      `forensic-${new Date().toISOString().split("T")[0]}.jsonl`
    );

    // Create directory if not exists
    if (!fs.existsSync(logDir)) {
      fs.mkdirSync(logDir, { recursive: true });
    }

    // Append to JSONL file (one JSON object per line)
    fs.appendFileSync(logFile, JSON.stringify(forensicData) + "\n");
  }
}

export default new ForensicService();
