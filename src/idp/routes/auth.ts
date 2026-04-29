import type { Router, Request, Response } from 'express';
import { Router as createRouter } from 'express';
import { z } from 'zod';
import { authenticateUser, findUserById } from '../flows/oidc.js';
import { issueTokenSet, generateRefreshToken, generateSessionId } from '../flows/token-issuer.js';
import { tokenBlocklist } from '../../session/token-blocklist.js';
import { refreshRotation } from '../../session/refresh-rotation.js';
import { signJWT, verifyJWT } from '../../shared/jwt.js';
import { keyManager } from '../keys/key-manager.js';
import { decodeJWTUnsafe, isAccessTokenPayload } from '../../shared/jwt.js';
import { config } from '../../shared/config.js';
import { createLogger } from '../../shared/logger.js';
import {
  isAuthError,
  TokenMissingError,
  TokenInvalidError,
  RefreshTokenInvalidError,
} from '../../shared/errors.js';

const log = createLogger('auth-routes');

const loginSchema = z.object({
  email: z.string().email(),
  password: z.string().min(1),
  nonce: z.string().optional(),
});

const refreshSchema = z.object({
  refreshToken: z.string().min(1),
});

const introspectSchema = z.object({
  token: z.string().min(1),
});

export const authRouter: Router = createRouter();

// POST /auth/login
authRouter.post('/login', async (req: Request, res: Response) => {
  const parsed = loginSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'VALIDATION_ERROR', details: parsed.error.flatten() });
  }

  const { email, password, nonce } = parsed.data;

  try {
    const user = await authenticateUser(email, password);
    const sessionId = generateSessionId();
    const tokens = await issueTokenSet(user, sessionId, nonce);
    const refreshToken = generateRefreshToken();

    await refreshRotation.store(refreshToken, {
      userId: user.id,
      sub: user.id,
      email: user.email,
      sessionId,
      family: refreshToken.slice(0, 16),
      jti: refreshToken,
      createdAt: Date.now(),
      expiresAt: Date.now() + config.REFRESH_TOKEN_TTL * 1000,
    });

    log.info('Login successful', { userId: user.id, email: user.email });

    return res.json({
      access_token: tokens.accessToken,
      refresh_token: refreshToken,
      id_token: tokens.idToken,
      token_type: tokens.tokenType,
      expires_in: tokens.expiresIn,
      scope: tokens.scope,
    });
  } catch (err) {
    if (isAuthError(err)) {
      return res.status(err.statusCode).json(err.toJSON());
    }
    log.error('Login error', { err });
    return res.status(500).json({ error: 'INTERNAL_ERROR' });
  }
});

// POST /auth/refresh
authRouter.post('/refresh', async (req: Request, res: Response) => {
  const parsed = refreshSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'VALIDATION_ERROR', details: parsed.error.flatten() });
  }

  const { refreshToken } = parsed.data;

  try {
    const { record, newRefreshToken } = await refreshRotation.rotate(refreshToken);
    const user = findUserById(record.userId);

    if (!user) {
      await refreshRotation.revokeFamily(record.family);
      return res.status(401).json({ error: 'USER_NOT_FOUND' });
    }

    const tokens = await issueTokenSet(user, record.sessionId);

    log.info('Token refreshed', { userId: user.id, sessionId: record.sessionId });

    return res.json({
      access_token: tokens.accessToken,
      refresh_token: newRefreshToken,
      id_token: tokens.idToken,
      token_type: tokens.tokenType,
      expires_in: tokens.expiresIn,
      scope: tokens.scope,
    });
  } catch (err) {
    if (isAuthError(err)) {
      return res.status(err.statusCode).json(err.toJSON());
    }
    log.error('Refresh error', { err });
    return res.status(500).json({ error: 'INTERNAL_ERROR' });
  }
});

// POST /auth/logout
authRouter.post('/logout', async (req: Request, res: Response) => {
  const authHeader = req.headers.authorization;
  const refreshToken = req.body?.refreshToken as string | undefined;

  if (authHeader?.startsWith('Bearer ')) {
    const token = authHeader.slice(7);
    try {
      const payload = decodeJWTUnsafe(token);
      if (payload.jti && payload.exp) {
        const ttl = Math.max(0, payload.exp - Math.floor(Date.now() / 1000));
        await tokenBlocklist.add(payload.jti, ttl);
        log.info('Access token revoked', { jti: payload.jti });
      }
    } catch {
      // ignore malformed token on logout
    }
  }

  if (refreshToken) {
    try {
      await refreshRotation.revoke(refreshToken);
      log.info('Refresh token revoked');
    } catch {
      // ignore if already expired
    }
  }

  return res.json({ message: 'Logged out successfully' });
});

// POST /auth/introspect — RFC 7662
authRouter.post('/introspect', async (req: Request, res: Response) => {
  const parsed = introspectSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'VALIDATION_ERROR' });
  }

  const { token } = parsed.data;

  try {
    const { kid, privateKey: _unused, ...activeKey } = keyManager.getActiveKey();
    const publicKey = keyManager.getKey(kid).publicKey;

    const { payload } = await verifyJWT(token, publicKey, { issuer: config.IDP_ISSUER });

    if (!isAccessTokenPayload(payload)) {
      return res.json({ active: false });
    }

    if (payload.jti) {
      const revoked = await tokenBlocklist.isBlocked(payload.jti);
      if (revoked) return res.json({ active: false });
    }

    return res.json({
      active: true,
      sub: payload.sub,
      email: payload.email,
      roles: payload.roles,
      scope: payload.scope,
      exp: payload.exp,
      iat: payload.iat,
      iss: payload.iss,
    });
  } catch {
    return res.json({ active: false });
  }
});
