import mongoose from "mongoose";
import geolocationService from "./geolocation_service.js";
import fingerprintUtil from "../utils/fingerprint_util.js";
import ipUtil from "../utils/ip_util.js";
import VisitorLog from "../models/visitor_model.js";
import Anomaly from "../models/anomaly_model.js";
import crypto from "crypto";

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
        queryParams: JSON.stringify(req.query),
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

      // Timing data (critical for forensics)
      timing: {
        serverReceived: timestamp,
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
    // Attempt transactional write for atomicity; fall back to non-transactional
    // writes when running against standalone MongoDB (no replica set).
    const useTransaction = await this.#canUseTransactions();

    if (useTransaction) {
      return this.#storeWithTransaction(forensicData);
    }
    return this.#storeWithoutTransaction(forensicData);
  }

  async #storeWithTransaction(forensicData) {
    const session = await mongoose.startSession();
    try {
      session.startTransaction();

      const anomalyIds = [];
      if (forensicData.anomalies && forensicData.anomalies.length > 0) {
        const createdAnomalies = await Anomaly.insertMany(
          forensicData.anomalies,
          { session }
        );
        anomalyIds.push(...createdAnomalies.map((a) => a._id));
      }

      const visitorData = { ...forensicData, anomalies: anomalyIds };
      await VisitorLog.create([visitorData], { session });

      await session.commitTransaction();
      return true;
    } catch (error) {
      await session.abortTransaction();
      console.error("Failed to store forensic data:", error);
      throw error;
    } finally {
      session.endSession();
    }
  }

  async #storeWithoutTransaction(forensicData) {
    try {
      const anomalyIds = [];
      if (forensicData.anomalies && forensicData.anomalies.length > 0) {
        const createdAnomalies = await Anomaly.insertMany(
          forensicData.anomalies
        );
        anomalyIds.push(...createdAnomalies.map((a) => a._id));
      }

      const visitorData = { ...forensicData, anomalies: anomalyIds };
      await VisitorLog.create(visitorData);

      return true;
    } catch (error) {
      console.error("Failed to store forensic data:", error);
      throw error;
    }
  }

  /** Check once whether the connected topology supports transactions (replica set / sharded). */
  async #canUseTransactions() {
    if (this._transactionSupport !== undefined) return this._transactionSupport;

    try {
      const admin = mongoose.connection.db.admin();
      const info = await admin.command({ hello: 1 });
      // setName is present on replica set members; msg === "isdbgrid" on mongos
      this._transactionSupport = !!(info.setName || info.msg === "isdbgrid");
    } catch {
      this._transactionSupport = false;
    }
    return this._transactionSupport;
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
    if (ua.includes("Edg")) return "Edge";
    if (ua.includes("Chrome")) return "Chrome";
    if (ua.includes("Firefox")) return "Firefox";
    if (ua.includes("Safari") && !ua.includes("Chrome")) return "Safari";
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

    // Missing referer (possible direct/scripted access)
    if (!req.headers["referer"]) {
      anomalies.push({
        type: "MISSING_REFERER",
        severity: "LOW",
        details: "No referer header present",
      });
    }

    return anomalies;
  }

  /**
   * Generate request signature for integrity verification
   */
  generateRequestSignature(req, ip, timestamp) {
    const secret = process.env.SIGNATURE_SECRET || "default-dev-secret";
    const dataToSign = [
      ip,
      req.headers["user-agent"],
      req.path,
      timestamp.getTime(),
    ].join("|");

    return crypto
      .createHmac("sha256", secret)
      .update(dataToSign)
      .digest("hex");
  }
}

export default new ForensicService();
