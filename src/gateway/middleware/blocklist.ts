import type { Request, Response, NextFunction } from 'express';
import { tokenBlocklist } from '../../session/token-blocklist.js';
import { createLogger } from '../../shared/logger.js';
import { TokenRevokedError } from '../../shared/errors.js';

const log = createLogger('blocklist-middleware');

/**
 * Checks the Redis blocklist for the token's jti on every request.
 * Must run AFTER jwtValidator (which populates req.tokenJti).
 *
 * Design: blocklist entries TTL = remaining token lifetime, so Redis
 * auto-expires them. No separate cleanup job needed.
 */
export async function blocklistCheck(
  req: Request,
  res: Response,
  next: NextFunction,
): Promise<void> {
  const jti = req.tokenJti;

  if (!jti) {
    next();
    return;
  }

  try {
    const isRevoked = await tokenBlocklist.isBlocked(jti);

    if (isRevoked) {
      log.warn('Revoked token used', { jti, userId: req.user?.sub });
      res.status(401).json(new TokenRevokedError().toJSON());
      return;
    }

    next();
  } catch (err) {
    // Fail open: if Redis is unavailable, allow the request through
    // This is a deliberate trade-off: availability > revocation guarantee during outage
    log.error('Blocklist Redis error, failing open', { err });
    next();
  }
}
