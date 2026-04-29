import { randomBytes, randomUUID } from 'crypto';
import { signJWT } from '../../shared/jwt.js';
import { keyManager } from '../keys/key-manager.js';
import { config } from '../../shared/config.js';
import type { User, AccessTokenPayload, IDTokenPayload } from '../../shared/types.js';

export interface TokenSet {
  accessToken: string;
  refreshToken: string;
  idToken: string;
  tokenType: 'Bearer';
  expiresIn: number;
  scope: string;
}

export async function issueTokenSet(
  user: User,
  sessionId: string,
  nonce?: string,
): Promise<TokenSet> {
  const { kid, privateKey } = keyManager.getActiveKey();
  const now = Math.floor(Date.now() / 1000);
  const jti = randomUUID();

  const accessPayload: Omit<AccessTokenPayload, 'iat' | 'exp'> = {
    sub: user.id,
    email: user.email,
    name: user.name,
    roles: user.roles,
    department: user.department,
    clearance: user.clearance,
    scope: 'openid profile email',
    iss: config.IDP_ISSUER,
    aud: ['gateway', 'service-a', 'service-b'],
    jti,
  };

  const accessToken = await signJWT(
    { ...accessPayload, sid: sessionId },
    privateKey,
    kid,
    config.ACCESS_TOKEN_TTL,
  );

  const idPayload: Omit<IDTokenPayload, 'iat' | 'exp'> = {
    sub: user.id,
    email: user.email,
    name: user.name,
    iss: config.IDP_ISSUER,
    aud: 'gateway',
    ...(nonce && { nonce }),
  };

  const idToken = await signJWT(
    idPayload as Record<string, unknown>,
    privateKey,
    kid,
    config.ID_TOKEN_TTL,
  );

  const refreshToken = randomBytes(64).toString('hex');

  return {
    accessToken,
    refreshToken,
    idToken,
    tokenType: 'Bearer',
    expiresIn: config.ACCESS_TOKEN_TTL,
    scope: 'openid profile email',
  };
}

export function generateRefreshToken(): string {
  return randomBytes(64).toString('hex');
}

export function generateSessionId(): string {
  return randomUUID();
}
