import rateLimit from "express-rate-limit";

/**
 * Rate limiter for forensic endpoint
 */
export const rateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 50, // Max 50 requests per window per IP
  message: { success: false, message: "Too many requests" },
  standardHeaders: true,
  legacyHeaders: false,

  // Custom key generator (use fingerprint if available)
  keyGenerator: (req) => {
    return (
      req.headers["x-forwarded-for"]?.split(",")[0] || req.socket.remoteAddress
    );
  },

  // Skip rate limit for trusted IPs (optional)
  skip: (req) => {
    const trustedIPs = process.env.TRUSTED_IPS?.split(",") || [];
    const clientIP =
      req.headers["x-forwarded-for"]?.split(",")[0] || req.socket.remoteAddress;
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

  // Allow if no origin (for testing with Postman/curl)
  if (!origin) {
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

  // Define allowed fields and their types
  const allowedFields = {
    sessionId: "string",
    timezone: "string",
    timezoneOffset: "number",
    screenResolution: "string",
    platform: "string",
    canvasFingerprint: "string",
    webglFingerprint: "string",
    audioFingerprint: "string",
    clientTimestamp: "string",
  };

  Object.keys(req.body).forEach((key) => {
    // Only allow whitelisted fields
    if (!allowedFields[key]) {
      return; // Skip unknown fields
    }

    const value = req.body[key];
    const expectedType = allowedFields[key];

    // Type validation
    if (expectedType === "string" && typeof value === "string") {
      // Sanitize strings: remove dangerous characters and limit length
      validatedBody[key] = value
        .replace(/[<>\"'`]/g, "")
        .substring(0, 5000); // Increased limit for fingerprints
    } else if (expectedType === "number" && typeof value === "number") {
      // Validate numbers are within reasonable bounds
      if (isFinite(value)) {
        validatedBody[key] = value;
      }
    }
  });

  // Replace body with validated data
  req.body = validatedBody;

  next();
};
