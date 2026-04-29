import type { Request, Response, NextFunction } from 'express';
import { extractKid, verifyJWT, isAccessTokenPayload } from '../../shared/jwt.js';
import { publicKeyCache } from '../public-key-cache.js';
import { config } from '../../shared/config.js';
import { createLogger } from '../../shared/logger.js';
import {
  TokenMissingError,
  TokenInvalidError,
  TokenExpiredError,
} from '../../shared/errors.js';
import type { AccessTokenPayload } from '../../shared/types.js';

declare global {
  namespace Express {
    interface Request {
      user?: AccessTokenPayload;
      tokenJti?: string;
    }
  }
}

const log = createLogger('jwt-validator');

/**
 * Validates JWT locally using the cached public key.
 * Zero network calls on the hot path — P99 < 1ms.
 * On unknown kid, triggers a one-time JWKS re-fetch (key rotation handling).
 */
export async function jwtValidator(
  req: Request,
  res: Response,
  next: NextFunction,
): Promise<void> {
  const authHeader = req.headers.authorization;

  if (!authHeader?.startsWith('Bearer ')) {
    res.status(401).json(new TokenMissingError().toJSON());
    return;
  }

  const token = authHeader.slice(7);

  try {
    const kid = extractKid(token);
    const publicKey = await publicKeyCache.getPublicKey(kid);

    if (!publicKey) {
      log.warn('No public key found for kid', { kid });
      res.status(401).json(new TokenInvalidError('Unknown signing key').toJSON());
      return;
    }

    const { payload } = await verifyJWT(token, publicKey, {
      issuer: config.IDP_ISSUER,
    });

    if (!isAccessTokenPayload(payload)) {
      res.status(401).json(new TokenInvalidError('Invalid token claims').toJSON());
      return;
    }

    req.user = payload as AccessTokenPayload;
    req.tokenJti = payload.jti;

    next();
  } catch (err: unknown) {
    const errorName = err instanceof Error ? err.name : 'UnknownError';

    if (errorName === 'JWTExpired') {
      res.status(401).json(new TokenExpiredError().toJSON());
      return;
    }

    log.warn('JWT validation failed', {
      error: err instanceof Error ? err.message : String(err),
    });
    res.status(401).json(new TokenInvalidError().toJSON());
  }
}
