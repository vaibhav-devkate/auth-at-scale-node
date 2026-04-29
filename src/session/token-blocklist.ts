import { redis } from './redis-store.js';
import { createLogger } from '../shared/logger.js';

const log = createLogger('token-blocklist');

const BLOCKLIST_PREFIX = 'blocklist:jti:';

class TokenBlocklist {
  /**
   * Add a JWT's jti to the blocklist. TTL should match remaining token lifetime
   * so Redis auto-expires entries — no maintenance job needed.
   */
  async add(jti: string, ttlSeconds: number): Promise<void> {
    if (ttlSeconds <= 0) return; // already expired, nothing to block

    const key = BLOCKLIST_PREFIX + jti;
    await redis().setex(key, ttlSeconds, '1');
    log.debug('Token added to blocklist', { jti, ttlSeconds });
  }

  async isBlocked(jti: string): Promise<boolean> {
    const key = BLOCKLIST_PREFIX + jti;
    const result = await redis().exists(key);
    return result === 1;
  }

  async remove(jti: string): Promise<void> {
    await redis().del(BLOCKLIST_PREFIX + jti);
  }
}

export const tokenBlocklist = new TokenBlocklist();
