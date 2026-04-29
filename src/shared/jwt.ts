import {
  SignJWT,
  jwtVerify,
  decodeJwt,
  decodeProtectedHeader,
  importJWK,
  exportJWK,
  type JWTPayload,
  type KeyLike,
} from 'jose';
import type { JWK, AccessTokenPayload } from './types.js';

export async function signJWT(
  payload: Record<string, unknown>,
  privateKey: KeyLike,
  kid: string,
  expiresInSeconds: number,
): Promise<string> {
  return new SignJWT(payload)
    .setProtectedHeader({ alg: 'RS256', kid, typ: 'JWT' })
    .setIssuedAt()
    .setExpirationTime(Math.floor(Date.now() / 1000) + expiresInSeconds)
    .sign(privateKey);
}

export async function verifyJWT(
  token: string,
  publicKey: KeyLike,
  options?: { issuer?: string; audience?: string },
): Promise<{ payload: JWTPayload; kid: string }> {
  const { payload, protectedHeader } = await jwtVerify(token, publicKey, {
    algorithms: ['RS256'],
    issuer: options?.issuer,
    audience: options?.audience,
  });
  return { payload, kid: protectedHeader.kid ?? '' };
}

export function decodeJWTUnsafe(token: string): JWTPayload {
  return decodeJwt(token);
}

export function extractKid(token: string): string {
  const header = decodeProtectedHeader(token);
  return header.kid ?? '';
}

export async function publicKeyToJWK(publicKey: KeyLike, kid: string): Promise<JWK> {
  const jwk = await exportJWK(publicKey);
  return {
    kty: jwk.kty ?? 'RSA',
    use: 'sig',
    alg: 'RS256',
    kid,
    n: jwk.n ?? '',
    e: jwk.e ?? '',
  };
}

export async function jwkToPublicKey(jwk: JWK): Promise<KeyLike> {
  return importJWK({ ...jwk, key_ops: ['verify'] }, 'RS256') as Promise<KeyLike>;
}

export function isAccessTokenPayload(payload: JWTPayload): payload is AccessTokenPayload & JWTPayload {
  return (
    typeof payload.sub === 'string' &&
    typeof payload.email === 'string' &&
    Array.isArray(payload.roles) &&
    typeof payload.jti === 'string'
  );
}
