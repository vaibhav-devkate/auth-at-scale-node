import { jwkToPublicKey } from '../shared/jwt.js';
import { config } from '../shared/config.js';
import { createLogger } from '../shared/logger.js';
import type { JWKSDocument, JWK } from '../shared/types.js';
import type { KeyLike } from 'jose';

const log = createLogger('public-key-cache');

interface CachedKey {
  publicKey: KeyLike;
  jwk: JWK;
  cachedAt: number;
}

class PublicKeyCache {
  private cache = new Map<string, CachedKey>();
  private lastFetchedAt = 0;
  private fetchInProgress: Promise<void> | null = null;
  private refreshTimer: NodeJS.Timeout | null = null;

  async initialize(retries = 5, delayMs = 1000): Promise<void> {
    for (let i = 0; i < retries; i++) {
      try {
        await this.fetchAndCache();
        this.scheduleProactiveRefresh();
        log.info('Public key cache initialized', { keys: this.cache.size });
        return;
      } catch (err) {
        if (i === retries - 1) throw err;
        log.warn(`Failed to initialize public key cache, retrying in ${delayMs}ms...`, { attempt: i + 1, retries });
        await new Promise(resolve => setTimeout(resolve, delayMs));
      }
    }
  }

  /**
   * Returns the CryptoKey for a given kid.
   * If kid is not in cache, triggers a re-fetch (handles key rotation transparently).
   * This is the zero-IdP-network-call hot path for known kids.
   */
  async getPublicKey(kid: string): Promise<KeyLike | null> {
    const cached = this.cache.get(kid);
    if (cached) return cached.publicKey;

    // Unknown kid — key may have rotated; re-fetch once
    log.info('Unknown kid, refreshing JWKS cache', { kid });
    await this.fetchAndCache();

    return this.cache.get(kid)?.publicKey ?? null;
  }

  private async fetchAndCache(): Promise<void> {
    // Deduplicate concurrent fetches
    if (this.fetchInProgress) {
      return this.fetchInProgress;
    }

    this.fetchInProgress = this.doFetch().finally(() => {
      this.fetchInProgress = null;
    });

    return this.fetchInProgress;
  }

  private async doFetch(): Promise<void> {
    const now = Date.now();
    const elapsed = now - this.lastFetchedAt;

    // Throttle: don't re-fetch more than once per 10 seconds
    if (this.lastFetchedAt > 0 && elapsed < 10_000) {
      return;
    }

    try {
      const res = await fetch(config.GATEWAY_JWKS_URL, {
        headers: { Accept: 'application/json' },
        signal: AbortSignal.timeout(5000),
      });

      if (!res.ok) {
        throw new Error(`JWKS fetch failed: ${res.status}`);
      }

      const jwks: JWKSDocument = await res.json() as JWKSDocument;
      const newCache = new Map<string, CachedKey>();

      await Promise.all(
        jwks.keys.map(async (jwk) => {
          const publicKey = await jwkToPublicKey(jwk);
          newCache.set(jwk.kid, { publicKey, jwk, cachedAt: now });
        }),
      );

      this.cache = newCache;
      this.lastFetchedAt = now;
      log.info('JWKS cache refreshed', { keyCount: newCache.size });
    } catch (err) {
      log.error('Failed to fetch JWKS', { err, url: config.GATEWAY_JWKS_URL });
      // Keep existing cache on failure — fail open with stale keys
      if (this.cache.size === 0) {
        throw err; // Only throw if we have no keys at all
      }
    }
  }

  private scheduleProactiveRefresh(): void {
    this.refreshTimer = setInterval(() => {
      this.fetchAndCache().catch((err) =>
        log.error('Proactive JWKS refresh failed', { err }),
      );
    }, config.JWKS_REFRESH_INTERVAL_MS);

    this.refreshTimer.unref();
  }

  getCacheStats() {
    return {
      keyCount: this.cache.size,
      kids: Array.from(this.cache.keys()),
      lastFetchedAt: this.lastFetchedAt,
      ageMs: Date.now() - this.lastFetchedAt,
    };
  }

  destroy(): void {
    if (this.refreshTimer) clearInterval(this.refreshTimer);
  }
}

export const publicKeyCache = new PublicKeyCache();
