import axios from "axios";

class GeolocationService {
  constructor() {
    // Use environment variable for API key
    this.apiKey =
      process.env.IPSTACK_API_KEY || process.env.IPGEOLOCATION_API_KEY;
    this.cacheTimeout = 3600000; // 1 hour cache
    this.cache = new Map();

    // Periodic cache cleanup to prevent memory leaks
    this.startCacheCleanup();
  }

  /**
   * Start periodic cache cleanup
   */
  startCacheCleanup() {
    setInterval(() => {
      const now = Date.now();
      for (const [ip, entry] of this.cache.entries()) {
        if (now - entry.timestamp > this.cacheTimeout) {
          this.cache.delete(ip);
        }
      }
    }, this.cacheTimeout); // Run cleanup every hour
  }

  /**
   * Get geolocation data for IP address
   */
  async getLocation(ip) {
    // Skip private/local IPs
    if (this.isPrivateIP(ip)) {
      return null;
    }

    // Check cache first
    const cached = this.cache.get(ip);
    if (cached && Date.now() - cached.timestamp < this.cacheTimeout) {
      return cached.data;
    }

    try {
      // Option 1: ipstack API
      const response = await axios.get(
        `https://api.ipstack.com/${ip}?access_key=${this.apiKey}`,
        { timeout: 5000 }
      );

      const data = response.data;

      // Cache the result
      this.cache.set(ip, {
        data: data,
        timestamp: Date.now(),
      });

      return data;
    } catch (error) {
      console.error("Geolocation lookup failed:", error.message);
      return null;
    }
  }

  /**
   * Check if IP is private/local
   */
  isPrivateIP(ip) {
    if (!ip) return true;

    // Remove IPv6 prefix if present
    ip = ip.replace(/^::ffff:/, "");

    // Localhost
    if (ip === "127.0.0.1" || ip === "::1" || ip === "localhost") {
      return true;
    }

    // Private IP ranges
    const privateRanges = [
      /^10\./,
      /^172\.(1[6-9]|2\d|3[01])\./,
      /^192\.168\./,
      /^169\.254\./,
      /^fc00:/,
      /^fe80:/,
    ];

    return privateRanges.some((range) => range.test(ip));
  }
}

export default new GeolocationService();
