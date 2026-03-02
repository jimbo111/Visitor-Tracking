import mongoose from "mongoose";

const visitorLogSchema = new mongoose.Schema(
  {
    // Identifiers
    fingerprint: {
      type: String,
      required: true,
      index: true,
    },
    sessionId: {
      type: String,
      index: true,
    },

    // Network forensics
    network: {
      clientIP: { type: String, required: true, index: true },
      proxyChain: [String],
      forwardedFor: String,
      realIP: String,
      connectionType: String,
    },

    // Geolocation
    location: {
      country: { type: String, index: true },
      countryName: String,
      region: String,
      city: String,
      latitude: Number,
      longitude: Number,
      timezone: String,
      isp: String,
      asn: String,
      connectionType: String,
    },

    // Client forensics
    client: {
      userAgent: String,
      browser: String,
      os: String,
      device: String,
      language: String,
      timezone: String,
      timezoneOffset: Number,
      screenResolution: String,
      platform: String,
    },

    // Request forensics
    request: {
      method: String,
      path: { type: String, index: true },
      queryParams: String,
      referer: String,
      origin: String,
      host: String,
      protocol: String,
      secFetchSite: String,
      secFetchMode: String,
      secFetchDest: String,
    },

    // Connection forensics
    connection: {
      encrypted: Boolean,
      tlsVersion: String,
      cipher: String,
    },

    // Behavioral fingerprints
    behavior: {
      canvasFingerprint: String,
      webglFingerprint: String,
      audioFingerprint: String,
    },

    // Anomaly flags
    anomalies: [
      {
        type: mongoose.Schema.Types.ObjectId,
        ref: "Anomaly",
      },
    ],

    // Timing data (named "timing" to avoid collision with Mongoose timestamps option)
    timing: {
      serverReceived: { type: Date, default: Date.now, index: true },
      serverReceivedUnix: Number,
      clientReported: Date,
    },

    // Request signature
    requestSignature: String,
  },
  {
    timestamps: true, // Adds createdAt and updatedAt
  }
);

// Indexes for forensic queries
visitorLogSchema.index({
  "network.clientIP": 1,
  "timing.serverReceived": -1,
});
visitorLogSchema.index({ fingerprint: 1, "timing.serverReceived": -1 });
visitorLogSchema.index({ "location.country": 1 });

// TTL index - auto-delete after 90 days (GDPR compliance)
visitorLogSchema.index(
  { "timing.serverReceived": 1 },
  { expireAfterSeconds: 7776000 } // 90 days
);

export default mongoose.model("VisitorLog", visitorLogSchema);
