class IPUtil {
  /**
   * Extract IP data from request, handling proxies correctly
   */
  extractIPData(req) {
    const forwardedFor = req.headers["x-forwarded-for"];
    const realIP = req.headers["x-real-ip"];
    const cfConnectingIP = req.headers["cf-connecting-ip"];
    const directIP = req.socket.remoteAddress || req.connection.remoteAddress;

    let clientIP = directIP;
    let proxyChain = [];

    // Cloudflare (most trusted)
    if (cfConnectingIP) {
      clientIP = cfConnectingIP;
      proxyChain.push("cloudflare");
    }
    // X-Real-IP (nginx)
    else if (realIP) {
      clientIP = realIP;
      proxyChain.push("nginx");
    }
    // X-Forwarded-For (standard)
    else if (forwardedFor) {
      const ips = forwardedFor.split(",").map((ip) => ip.trim());
      clientIP = ips[0]; // First IP is the client
      proxyChain = ips.slice(1); // Rest are proxies
    }

    // Normalize IPv6
    clientIP = this.normalizeIP(clientIP);

    return {
      clientIP: clientIP,
      directIP: this.normalizeIP(directIP),
      realIP: realIP,
      forwardedFor: forwardedFor,
      proxyChain: proxyChain,
      connectionType: this.detectConnectionType(req),
    };
  }

  /**
   * Normalize IP address (remove IPv6 prefix)
   */
  normalizeIP(ip) {
    if (!ip) return null;
    return ip.replace(/^::ffff:/, "");
  }

  /**
   * Detect connection type from headers
   */
  detectConnectionType(req) {
    const headers = req.headers;

    if (headers["cf-connecting-ip"]) return "cloudflare";
    if (headers["x-real-ip"]) return "nginx_proxy";
    if (headers["x-forwarded-for"]) return "proxy";
    return "direct";
  }

  /**
   * Anonymize IP (GDPR compliance)
   */
  anonymizeIP(ip) {
    if (!ip) return null;

    // IPv4: Remove last octet
    if (ip.includes(".")) {
      const parts = ip.split(".");
      parts[3] = "0";
      return parts.join(".");
    }

    // IPv6: Remove last 80 bits
    if (ip.includes(":")) {
      const parts = ip.split(":");
      return parts.slice(0, 3).join(":") + "::";
    }

    return ip;
  }
}

export default new IPUtil();
