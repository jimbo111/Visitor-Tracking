import mongoose from "mongoose";

const anomalySchema = new mongoose.Schema(
  {
    type: {
      type: String,
      required: true,
      enum: [
        "TIMEZONE_MISMATCH",
        "DATACENTER_IP",
        "MISSING_SEC_HEADERS",
        "SUSPICIOUS_USER_AGENT",
        "MULTIPLE_PROXIES",
        "MISSING_REFERER",
      ],
    },
    severity: {
      type: String,
      required: true,
      enum: ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
    },
    details: {
      type: String,
      required: true,
    },
    detectedAt: {
      type: Date,
      default: Date.now,
    },
  },
  {
    timestamps: true,
  }
);

// TTL index — auto-delete after 90 days, matching VisitorLog TTL for GDPR compliance
anomalySchema.index({ detectedAt: 1 }, { expireAfterSeconds: 7776000 });

export default mongoose.model("Anomaly", anomalySchema);
