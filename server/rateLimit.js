// Simple sliding-window rate limiter middleware (no external dependencies)
function createRateLimiter({ windowMs = 60_000, max = 30, message = 'Too many requests. Please slow down.' } = {}) {
  const hits = new Map();

  // Periodic cleanup
  setInterval(() => {
    const cutoff = Date.now() - windowMs;
    for (const [key, timestamps] of hits) {
      const fresh = timestamps.filter(t => t > cutoff);
      if (fresh.length === 0) hits.delete(key);
      else hits.set(key, fresh);
    }
  }, windowMs).unref();

  return function rateLimit(req, res, next) {
    const ip = req.ip || req.socket?.remoteAddress || 'unknown';
    const now = Date.now();
    const cutoff = now - windowMs;
    const list = (hits.get(ip) || []).filter(t => t > cutoff);
    list.push(now);
    hits.set(ip, list);

    if (list.length > max) {
      return res.status(429).json({ error: message });
    }
    next();
  };
}

module.exports = { createRateLimiter };
