import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

// Mock Redis before importing blocklist
const mockGet = vi.fn();
const mockSetex = vi.fn();
const mockExists = vi.fn();
const mockDel = vi.fn();

vi.mock('../../src/session/redis-store.js', () => ({
  redis: () => ({
    get: mockGet,
    setex: mockSetex,
    exists: mockExists,
    del: mockDel,
    pipeline: () => ({
      zremrangebyscore: vi.fn().mockReturnThis(),
      zcard: vi.fn().mockReturnThis(),
      zadd: vi.fn().mockReturnThis(),
      expire: vi.fn().mockReturnThis(),
      exec: vi.fn().mockResolvedValue([[null, 0], [null, 0], [null, 0], [null, 0]]),
    }),
  }),
}));

const { tokenBlocklist } = await import('../../src/session/token-blocklist.js');

describe('TokenBlocklist', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('adds a jti to the blocklist with correct TTL', async () => {
    mockSetex.mockResolvedValue('OK');
    await tokenBlocklist.add('jti-abc', 900);
    expect(mockSetex).toHaveBeenCalledWith('blocklist:jti:jti-abc', 900, '1');
  });

  it('does not add when TTL <= 0 (already expired)', async () => {
    await tokenBlocklist.add('jti-expired', 0);
    expect(mockSetex).not.toHaveBeenCalled();

    await tokenBlocklist.add('jti-expired-neg', -10);
    expect(mockSetex).not.toHaveBeenCalled();
  });

  it('returns true for blocked token', async () => {
    mockExists.mockResolvedValue(1);
    const blocked = await tokenBlocklist.isBlocked('jti-revoked');
    expect(blocked).toBe(true);
    expect(mockExists).toHaveBeenCalledWith('blocklist:jti:jti-revoked');
  });

  it('returns false for non-blocked token', async () => {
    mockExists.mockResolvedValue(0);
    const blocked = await tokenBlocklist.isBlocked('jti-valid');
    expect(blocked).toBe(false);
  });

  it('removes a jti from the blocklist', async () => {
    mockDel.mockResolvedValue(1);
    await tokenBlocklist.remove('jti-to-remove');
    expect(mockDel).toHaveBeenCalledWith('blocklist:jti:jti-to-remove');
  });
});
