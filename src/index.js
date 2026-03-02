import express from "express";
import mongoose from "mongoose";
import cors from "cors";
import dotenv from "dotenv";
import visitorController from "./controller/visitor_controller.js";
import {
  rateLimiter,
  validateOrigin,
  sanitizeInput,
} from "./middleware/security_middleware.js";

// Load environment variables
dotenv.config();

const app = express();
const PORT = process.env.PORT || 3000;

// Trust first proxy (configurable for deployment behind load balancers)
app.set("trust proxy", 1);

// Middleware
app.use(express.json({ limit: "10kb" }));
app.use(express.urlencoded({ extended: true, limit: "10kb" }));

// CORS Configuration
const allowedOrigins = process.env.ALLOWED_ORIGINS?.split(",") || [
  "http://localhost:3000",
];
app.use(
  cors({
    origin: allowedOrigins,
    credentials: true,
  })
);

// Health check endpoint
app.get("/", (req, res) => {
  res.json({
    status: "online",
    message: "Visitor Forensics Tracker API",
    version: "1.0.0",
  });
});

// Forensic tracking endpoint
app.post(
  "/api/track",
  rateLimiter,
  validateOrigin,
  sanitizeInput,
  visitorController.trackVisitor
);

// 404 handler
app.use((req, res) => {
  res.status(404).json({
    success: false,
    message: "Endpoint not found",
  });
});

// Error handler
app.use((err, req, res, next) => {
  console.error("Server error:", err);
  res.status(500).json({
    success: false,
    message: "Internal server error",
  });
});

// Database connection
const connectDB = async () => {
  try {
    const mongoURI =
      process.env.MONGODB_URI || "mongodb://localhost:27017/visitor-forensics";

    await mongoose.connect(mongoURI);

    console.log("MongoDB connected successfully");
  } catch (error) {
    console.error(" MongoDB connection error:", error);
    process.exit(1);
  }
};

// Start server
let server;

const startServer = async () => {
  await connectDB();

  server = app.listen(PORT, () => {
    console.log(` Server running on port ${PORT}`);
    console.log(` Environment: ${process.env.NODE_ENV || "development"}`);
    console.log(` Tracking endpoint: http://localhost:${PORT}/api/track`);
  });
};

startServer().catch((err) => {
  console.error("Failed to start server:", err);
  process.exit(1);
});

// Graceful shutdown — close HTTP server first, then DB
const shutdown = async (signal) => {
  console.log(`\n ${signal} received. Shutting down gracefully...`);
  if (server) {
    server.close();
  }
  await mongoose.connection.close();
  process.exit(0);
};

process.on("SIGINT", () => shutdown("SIGINT").catch(() => process.exit(1)));
process.on("SIGTERM", () => shutdown("SIGTERM").catch(() => process.exit(1)));
