import rateLimit from "express-rate-limit";
import ipUtil from "../utils/ip_util.js";

/**
 * Rate limiter for forensic endpoint
 */
export const rateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 50, // Max 50 requests per window per IP
  message: { success: false, message: "Too many requests" },
  standardHeaders: true,
  legacyHeaders: false,

  // Use centralized IP extraction for consistency
  keyGenerator: (req) => {
    return ipUtil.extractIPData(req).clientIP || req.socket?.remoteAddress;
  },

  // Skip rate limit for trusted IPs (optional)
  skip: (req) => {
    const trustedIPs = process.env.TRUSTED_IPS?.split(",") || [];
    const clientIP = ipUtil.extractIPData(req).clientIP;
    return trustedIPs.includes(clientIP);
  },
});

/**
 * Validate origin header
 */
const ORIGIN_VALIDATION_ENABLED = true;

export const validateOrigin = (req, res, next) => {
  if (!ORIGIN_VALIDATION_ENABLED) {
    return next();
  }

  const allowedOrigins = process.env.ALLOWED_ORIGINS?.split(",").map(o => o.trim()) || [];

  const origin = req.headers["origin"];

  // In production, require Origin header to prevent blind server-to-server abuse
  if (!origin) {
    if (process.env.NODE_ENV === "production") {
      return res.status(403).json({
        success: false,
        message: "Forbidden",
      });
    }
    return next();
  }

  // Check if origin is allowed
  if (allowedOrigins.includes(origin)) {
    res.header("Access-Control-Allow-Origin", origin);
    res.header("Access-Control-Allow-Credentials", "true");
    return next();
  }

  // Block unauthorized origin
  console.warn(`Blocked request from unauthorized origin: ${origin}`);
  return res.status(403).json({
    success: false,
    message: "Forbidden",
  });
};

/**
 * Sanitize and validate input data
 */
export const sanitizeInput = (req, res, next) => {
  if (!req.body || typeof req.body !== "object") {
    return res.status(400).json({
      success: false,
      message: "Invalid request body",
    });
  }

  // Validate and sanitize each field
  const validatedBody = {};

  // Define allowed fields, types, and per-field max lengths
  const allowedFields = {
    sessionId: { type: "string", maxLen: 128 },
    timezone: { type: "string", maxLen: 100 },
    timezoneOffset: { type: "number" },
    screenResolution: { type: "string", maxLen: 20 },
    platform: { type: "string", maxLen: 50 },
    canvasFingerprint: { type: "string", maxLen: 10000 },
    webglFingerprint: { type: "string", maxLen: 10000 },
    audioFingerprint: { type: "string", maxLen: 10000 },
    clientTimestamp: { type: "string", maxLen: 30 },
  };

  Object.keys(req.body).forEach((key) => {
    // Only allow whitelisted fields
    if (!allowedFields[key]) {
      return; // Skip unknown fields
    }

    const value = req.body[key];
    const fieldDef = allowedFields[key];

    // Type validation
    if (fieldDef.type === "string" && typeof value === "string") {
      // Sanitize strings: remove dangerous characters and enforce per-field length
      validatedBody[key] = value
        .replace(/[<>\"'`]/g, "")
        .substring(0, fieldDef.maxLen);
    } else if (fieldDef.type === "number" && typeof value === "number") {
      // Validate numbers are within reasonable bounds
      if (isFinite(value)) {
        validatedBody[key] = value;
      }
    }
  });

  // Replace body with validated data
  req.body = validatedBody;

  // Sanitize query params: stringify to prevent object injection into MongoDB
  if (req.query && typeof req.query === "object") {
    const sanitizedQuery = {};
    for (const [k, v] of Object.entries(req.query)) {
      sanitizedQuery[k] = typeof v === "string" ? v.substring(0, 200) : String(v);
    }
    req.query = sanitizedQuery;
  }

  next();
};
