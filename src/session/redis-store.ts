import Redis from 'ioredis';
import { config } from '../shared/config.js';
import { createLogger } from '../shared/logger.js';

const log = createLogger('redis-store');

class RedisStore {
  private client: Redis | null = null;

  getClient(): Redis {
    if (!this.client) {
      this.client = new Redis(config.REDIS_URL, {
        maxRetriesPerRequest: 3,
        enableReadyCheck: true,
        lazyConnect: false,
        retryStrategy: (times) => {
          if (times > 10) return null;
          return Math.min(times * 100, 3000);
        },
      });

      this.client.on('connect', () => log.info('Redis connected'));
      this.client.on('error', (err) => log.error('Redis error', { err: err.message }));
      this.client.on('reconnecting', () => log.warn('Redis reconnecting'));
    }
    return this.client;
  }

  async disconnect(): Promise<void> {
    await this.client?.quit();
    this.client = null;
  }
}

export const redisStore = new RedisStore();
export const redis = () => redisStore.getClient();
