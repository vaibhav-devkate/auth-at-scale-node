import type { Request, Response, NextFunction } from 'express';
import { redis } from '../../session/redis-store.js';
import { config } from '../../shared/config.js';
import { createLogger } from '../../shared/logger.js';
import { RateLimitError } from '../../shared/errors.js';

const log = createLogger('rate-limiter');

interface RateLimiterOptions {
  windowMs: number;
  max: number;
  keyPrefix?: string;
  keyFn?: (req: Request) => string;
}

/**
 * Sliding window rate limiter using Redis sorted sets.
 *
 * Algorithm:
 *   1. Remove scores older than (now - windowMs)
 *   2. Count remaining entries
 *   3. If count >= max → reject
 *   4. Add current request with score = now
 *   5. Set key TTL = windowMs
 *
 * This is more accurate than a fixed window because it distributes
 * requests evenly: no burst allowed at window boundaries.
 */
function createRateLimiter(opts: RateLimiterOptions) {
  const { windowMs, max, keyPrefix = 'rl', keyFn } = opts;
  const windowSeconds = Math.ceil(windowMs / 1000);

  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    const identifier = keyFn ? keyFn(req) : getClientIP(req);
    const key = `${keyPrefix}:${identifier}`;
    const now = Date.now();
    const windowStart = now - windowMs;

    try {
      const client = redis();
      const pipeline = client.pipeline();

      // Remove requests outside the window
      pipeline.zremrangebyscore(key, '-inf', windowStart);
      // Count remaining
      pipeline.zcard(key);
      // Add current request (score = timestamp for ordering, member = unique id)
      pipeline.zadd(key, now, `${now}-${Math.random()}`);
      // Set TTL
      pipeline.expire(key, windowSeconds);

      const results = await pipeline.exec();
      const count = (results?.[1]?.[1] as number) ?? 0;

      res.setHeader('X-RateLimit-Limit', max);
      res.setHeader('X-RateLimit-Remaining', Math.max(0, max - count - 1));
      res.setHeader('X-RateLimit-Reset', Math.ceil((now + windowMs) / 1000));

      if (count >= max) {
        res.setHeader('Retry-After', windowSeconds);
        log.warn('Rate limit exceeded', { identifier, count, max });
        res.status(429).json(new RateLimitError().toJSON());
        return;
      }

      next();
    } catch (err) {
      // Fail open: if Redis is unavailable, don't block requests
      log.error('Rate limiter Redis error, failing open', { err });
      next();
    }
  };
}

function getClientIP(req: Request): string {
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string') {
    return forwarded.split(',')[0]?.trim() ?? req.ip ?? 'unknown';
  }
  return req.ip ?? 'unknown';
}

export const globalRateLimiter = createRateLimiter({
  windowMs: config.RATE_LIMIT_WINDOW_MS,
  max: config.RATE_LIMIT_MAX_REQUESTS,
  keyPrefix: 'rl:global',
});

export const authRateLimiter = createRateLimiter({
  windowMs: config.RATE_LIMIT_WINDOW_MS,
  max: config.AUTH_RATE_LIMIT_MAX,
  keyPrefix: 'rl:auth',
});

export const perUserRateLimiter = createRateLimiter({
  windowMs: config.RATE_LIMIT_WINDOW_MS,
  max: config.RATE_LIMIT_MAX_REQUESTS,
  keyPrefix: 'rl:user',
  keyFn: (req) => req.user?.sub ?? getClientIP(req),
});
