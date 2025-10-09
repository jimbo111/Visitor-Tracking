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

  const allowedOrigins = ["https://sanggkim.com", "https://www.sanggkim.com"];

  const origin = req.headers["origin"];

  // Allow if no origin (for testing with Postman/curl)
  // if (!origin) {
  //   return next();
  // }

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
 * Sanitize input data
 */
export const sanitizeInput = (req, res, next) => {
  if (req.body) {
    // Sanitize string fields
    Object.keys(req.body).forEach((key) => {
      if (typeof req.body[key] === "string") {
        // Remove potentially dangerous characters
        req.body[key] = req.body[key]
          .replace(/[<>\"']/g, "")
          .substring(0, 1000); // Limit length
      }
    });
  }

  next();
};
