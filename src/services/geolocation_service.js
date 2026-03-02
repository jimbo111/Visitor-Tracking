import axios from "axios";

const MAX_CACHE_SIZE = 10000;
const IP_PATTERN = /^[\d.a-fA-F:]+$/;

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
    const timer = setInterval(() => {
      const now = Date.now();
      for (const [ip, entry] of this.cache.entries()) {
        if (now - entry.timestamp > this.cacheTimeout) {
          this.cache.delete(ip);
        }
      }
    }, this.cacheTimeout); // Run cleanup every hour

    // Allow process to exit cleanly without waiting for this timer
    timer.unref();
  }

  /**
   * Evict oldest entries when cache exceeds max size
   */
  evictOldest() {
    if (this.cache.size <= MAX_CACHE_SIZE) return;

    const entriesToRemove = this.cache.size - MAX_CACHE_SIZE;
    const iterator = this.cache.keys();
    for (let i = 0; i < entriesToRemove; i++) {
      const key = iterator.next().value;
      this.cache.delete(key);
    }
  }

  /**
   * Get geolocation data for IP address
   */
  async getLocation(ip) {
    // Skip private/local IPs
    if (this.isPrivateIP(ip)) {
      return null;
    }

    // Validate IP format to prevent SSRF
    if (!ip || !IP_PATTERN.test(ip)) {
      return null;
    }

    // Check cache first
    const cached = this.cache.get(ip);
    if (cached && Date.now() - cached.timestamp < this.cacheTimeout) {
      return cached.data;
    }

    try {
      // IPStack free tier requires http:// (not https)
      const encodedIP = encodeURIComponent(ip);
      const response = await axios.get(
        `http://api.ipstack.com/${encodedIP}?access_key=${this.apiKey}`,
        { timeout: 5000 }
      );

      const data = response.data;

      // IPStack returns success: false on errors (invalid key, quota exceeded)
      if (data.success === false) {
        console.error("IPStack API error:", data.error?.info);
        // Cache null to avoid wasting API quota on repeated calls
        this.cache.set(ip, { data: null, timestamp: Date.now() });
        this.evictOldest();
        return null;
      }

      // Cache the result
      this.cache.set(ip, {
        data: data,
        timestamp: Date.now(),
      });
      this.evictOldest();

      return data;
    } catch (error) {
      console.error("Geolocation lookup failed:", error.message);
      // Cache null for failed lookups to avoid retrying immediately
      this.cache.set(ip, { data: null, timestamp: Date.now() });
      this.evictOldest();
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
