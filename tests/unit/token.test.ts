import { describe, it, expect, beforeAll } from 'vitest';
import { generateKeyPair } from 'jose';
import { signJWT, verifyJWT, extractKid, decodeJWTUnsafe, isAccessTokenPayload } from '../../src/shared/jwt.js';
import type { AccessTokenPayload } from '../../src/shared/types.js';

const TEST_ISSUER = 'http://localhost:3000';
const TEST_KID = 'test-key-001';

let privateKey: CryptoKey;
let publicKey: CryptoKey;

beforeAll(async () => {
  const pair = await generateKeyPair('RS256', { modulusLength: 2048, extractable: true });
  privateKey = pair.privateKey;
  publicKey = pair.publicKey;
});

describe('JWT signing and verification', () => {
  it('signs and verifies a valid token', async () => {
    const payload = {
      sub: 'usr_001',
      email: 'alice@example.com',
      name: 'Alice Admin',
      roles: ['admin'],
      department: 'engineering',
      clearance: 5,
      scope: 'openid profile email',
      iss: TEST_ISSUER,
      aud: ['gateway'],
      jti: 'jti-abc123',
    };

    const token = await signJWT(payload, privateKey, TEST_KID, 900);
    expect(typeof token).toBe('string');
    expect(token.split('.')).toHaveLength(3);

    const { payload: verified, kid } = await verifyJWT(token, publicKey);
    expect(verified.sub).toBe('usr_001');
    expect(verified.email).toBe('alice@example.com');
    expect(kid).toBe(TEST_KID);
  });

  it('includes correct expiry', async () => {
    const before = Math.floor(Date.now() / 1000);
    const token = await signJWT({ sub: 'x', iss: TEST_ISSUER, aud: ['test'] }, privateKey, TEST_KID, 900);
    const { payload } = await verifyJWT(token, publicKey);
    const after = Math.floor(Date.now() / 1000);

    expect(payload.exp).toBeGreaterThanOrEqual(before + 899);
    expect(payload.exp).toBeLessThanOrEqual(after + 901);
  });

  it('rejects token signed with wrong key', async () => {
    const { privateKey: otherPrivate } = await generateKeyPair('RS256', { modulusLength: 2048 });
    const token = await signJWT({ sub: 'x' }, otherPrivate, TEST_KID, 900);
    await expect(verifyJWT(token, publicKey)).rejects.toThrow();
  });

  it('rejects expired token', async () => {
    // TTL of -1 means already expired
    const token = await signJWT({ sub: 'x', iss: TEST_ISSUER, aud: ['test'] }, privateKey, TEST_KID, -1);
    await expect(verifyJWT(token, publicKey)).rejects.toThrow();
  });

  it('rejects tampered payload', async () => {
    const token = await signJWT({ sub: 'alice', role: 'viewer' }, privateKey, TEST_KID, 900);
    const [header, , sig] = token.split('.');
    const tampered = Buffer.from(JSON.stringify({ sub: 'alice', role: 'admin' })).toString('base64url');
    const tamperedToken = `${header}.${tampered}.${sig}`;
    await expect(verifyJWT(token, publicKey)).resolves.toBeTruthy();
    await expect(verifyJWT(tamperedToken, publicKey)).rejects.toThrow();
  });
});

describe('extractKid', () => {
  it('extracts kid from token header', async () => {
    const token = await signJWT({ sub: 'x' }, privateKey, 'my-kid-v2', 900);
    expect(extractKid(token)).toBe('my-kid-v2');
  });
});

describe('decodeJWTUnsafe', () => {
  it('decodes payload without verification', async () => {
    const payload = { sub: 'usr_001', email: 'alice@example.com', roles: ['admin'], jti: 'abc' };
    const token = await signJWT(payload, privateKey, TEST_KID, 900);
    const decoded = decodeJWTUnsafe(token);
    expect(decoded.sub).toBe('usr_001');
    expect(decoded.email).toBe('alice@example.com');
  });
});

describe('isAccessTokenPayload', () => {
  it('returns true for valid access token payload', async () => {
    const payload = {
      sub: 'usr_001',
      email: 'alice@example.com',
      name: 'Alice',
      roles: ['admin'],
      department: 'engineering',
      clearance: 5,
      scope: 'openid',
      iss: TEST_ISSUER,
      aud: ['gateway'],
      jti: 'abc123',
    };
    const token = await signJWT(payload, privateKey, TEST_KID, 900);
    const { payload: verified } = await verifyJWT(token, publicKey);
    expect(isAccessTokenPayload(verified)).toBe(true);
  });

  it('returns false for missing required fields', () => {
    expect(isAccessTokenPayload({ sub: 'x' })).toBe(false);
    expect(isAccessTokenPayload({ sub: 'x', email: 'e', roles: [] })).toBe(false);
  });
});
