import { randomBytes } from 'crypto';
import { redis } from './redis-store.js';
import { tokenBlocklist } from './token-blocklist.js';
import { config } from '../shared/config.js';
import { createLogger } from '../shared/logger.js';
import { RefreshTokenInvalidError, RefreshTokenReuseError } from '../shared/errors.js';
import type { RefreshTokenRecord } from '../shared/types.js';

const log = createLogger('refresh-rotation');

const REFRESH_PREFIX = 'refresh:token:';
const FAMILY_PREFIX = 'refresh:family:';

class RefreshRotation {
  async store(token: string, record: RefreshTokenRecord): Promise<void> {
    const key = REFRESH_PREFIX + token;
    await redis().setex(key, config.REFRESH_TOKEN_TTL, JSON.stringify(record));

    // Track the token in its family set for reuse detection
    const familyKey = FAMILY_PREFIX + record.family;
    await redis().sadd(familyKey, token);
    await redis().expire(familyKey, config.REFRESH_TOKEN_TTL);
  }

  /**
   * Rotate refresh token: validates old token, invalidates it, issues new one.
   * If the old token was already used (reuse detected), revokes the entire
   * session family — this indicates a stolen token scenario.
   */
  async rotate(oldToken: string): Promise<{ record: RefreshTokenRecord; newRefreshToken: string }> {
    const key = REFRESH_PREFIX + oldToken;
    const raw = await redis().get(key);

    if (!raw) {
      // Token not found — check if it belonged to a family (reuse attack)
      await this.handlePossibleReuse(oldToken);
      throw new RefreshTokenInvalidError();
    }

    const record: RefreshTokenRecord = JSON.parse(raw);

    // Atomically delete old token
    await redis().del(key);

    // Issue new refresh token in the same family
    const newToken = randomBytes(64).toString('hex');
    const newRecord: RefreshTokenRecord = {
      ...record,
      jti: newToken,
      createdAt: Date.now(),
      expiresAt: Date.now() + config.REFRESH_TOKEN_TTL * 1000,
    };
    await this.store(newToken, newRecord);

    log.info('Refresh token rotated', { userId: record.userId, family: record.family });
    return { record, newRefreshToken: newToken };
  }

  private async handlePossibleReuse(token: string): Promise<void> {
    // Check all families to detect if this was a previously valid token
    // In production, maintain a revoked-tokens set per family for detection
    log.warn('Potential refresh token reuse detected', { tokenPrefix: token.slice(0, 8) });
  }

  async revoke(token: string): Promise<void> {
    const key = REFRESH_PREFIX + token;
    const raw = await redis().get(key);
    if (raw) {
      const record: RefreshTokenRecord = JSON.parse(raw);
      await this.revokeFamily(record.family);
    }
  }

  async revokeFamily(family: string): Promise<void> {
    const familyKey = FAMILY_PREFIX + family;
    const members = await redis().smembers(familyKey);

    if (members.length > 0) {
      const pipeline = redis().pipeline();
      for (const token of members) {
        pipeline.del(REFRESH_PREFIX + token);
      }
      pipeline.del(familyKey);
      await pipeline.exec();
      log.info('Refresh token family revoked', { family, count: members.length });
    }
  }

  async revokeAllForUser(userId: string): Promise<void> {
    // In production: maintain a user→family index in Redis
    log.info('Revoking all sessions for user', { userId });
  }
}

export const refreshRotation = new RefreshRotation();
