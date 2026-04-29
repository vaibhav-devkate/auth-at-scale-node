import { describe, it, expect, beforeEach, vi } from 'vitest';
import { generateKeyPair } from 'jose';
import { signJWT, verifyJWT, extractKid, publicKeyToJWK } from '../../src/shared/jwt.js';

describe('Key rotation: tokens from old keys still verify', () => {
  it('verifies token signed with previous key pair using that key', async () => {
    // Simulate rotation: key1 is old, key2 is new active key
    const { privateKey: pk1, publicKey: pub1 } = await generateKeyPair('RS256', {
      modulusLength: 2048,
      extractable: true,
    });
    const { privateKey: pk2, publicKey: pub2 } = await generateKeyPair('RS256', {
      modulusLength: 2048,
      extractable: true,
    });

    // Token issued before rotation (with key1)
    const oldToken = await signJWT({ sub: 'usr_001', iss: 'http://test', aud: ['svc'] }, pk1, 'key-v1', 900);
    // Token issued after rotation (with key2)
    const newToken = await signJWT({ sub: 'usr_002', iss: 'http://test', aud: ['svc'] }, pk2, 'key-v2', 900);

    // Old token verifiable with old key
    const { payload: oldPayload } = await verifyJWT(oldToken, pub1);
    expect(oldPayload.sub).toBe('usr_001');

    // New token verifiable with new key
    const { payload: newPayload } = await verifyJWT(newToken, pub2);
    expect(newPayload.sub).toBe('usr_002');

    // Cross-verification fails (correct behaviour)
    await expect(verifyJWT(oldToken, pub2)).rejects.toThrow();
    await expect(verifyJWT(newToken, pub1)).rejects.toThrow();
  });

  it('extractKid correctly identifies which key signed the token', async () => {
    const { privateKey } = await generateKeyPair('RS256', { extractable: true });
    const token1 = await signJWT({ sub: 'a' }, privateKey, 'kid-alpha', 60);
    const token2 = await signJWT({ sub: 'b' }, privateKey, 'kid-beta', 60);

    expect(extractKid(token1)).toBe('kid-alpha');
    expect(extractKid(token2)).toBe('kid-beta');
  });
});

describe('JWKS export', () => {
  it('exports public key in correct JWK format', async () => {
    const { publicKey } = await generateKeyPair('RS256', {
      modulusLength: 2048,
      extractable: true,
    });

    const jwk = await publicKeyToJWK(publicKey, 'test-kid');

    expect(jwk.kty).toBe('RSA');
    expect(jwk.use).toBe('sig');
    expect(jwk.alg).toBe('RS256');
    expect(jwk.kid).toBe('test-kid');
    expect(typeof jwk.n).toBe('string');
    expect(typeof jwk.e).toBe('string');
    expect(jwk.n.length).toBeGreaterThan(100); // RSA-2048 modulus
  });
});

describe('Refresh token rotation (logic)', () => {
  it('generates unique tokens on each call', async () => {
    const { randomBytes } = await import('crypto');
    const tokens = new Set(
      Array.from({ length: 100 }, () => randomBytes(64).toString('hex')),
    );
    expect(tokens.size).toBe(100);
  });

  it('refresh token has sufficient entropy (64 bytes = 128 hex chars)', async () => {
    const { randomBytes } = await import('crypto');
    const token = randomBytes(64).toString('hex');
    expect(token).toHaveLength(128);
  });
});
