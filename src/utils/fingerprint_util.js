import crypto from "crypto";

class FingerprintUtil {
  /**
   * Generate composite fingerprint from multiple factors
   */
  generateFingerprint(req, ip) {
    const components = [
      ip,
      req.headers["user-agent"] || "",
      req.headers["accept-language"] || "",
      req.headers["accept-encoding"] || "",
      req.body?.screenResolution || "",
      req.body?.timezone || "",
      req.body?.platform || "",
      req.body?.canvasFingerprint || "",
      req.body?.webglFingerprint || "",
    ];

    const fingerprintString = components.join("|");

    return crypto.createHash("sha256").update(fingerprintString).digest("hex");
  }

  /**
   * Generate browser fingerprint only (survives IP changes)
   */
  generateBrowserFingerprint(req) {
    const components = [
      req.headers["user-agent"] || "",
      req.body?.canvasFingerprint || "",
      req.body?.webglFingerprint || "",
      req.body?.audioFingerprint || "",
      req.body?.screenResolution || "",
      req.body?.platform || "",
    ];

    const fingerprintString = components.join("|");

    return crypto.createHash("sha256").update(fingerprintString).digest("hex");
  }
}

export default new FingerprintUtil();
