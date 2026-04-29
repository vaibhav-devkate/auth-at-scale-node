import { generateKeyPair } from 'jose';
import { randomBytes } from 'crypto';
import type { KeyPairRecord, JWKSDocument } from '../../shared/types.js';
import { publicKeyToJWK } from '../../shared/jwt.js';
import { KeyNotFoundError } from '../../shared/errors.js';
import { createLogger } from '../../shared/logger.js';
import { config } from '../../shared/config.js';

const log = createLogger('key-manager');

class KeyManager {
  private keys = new Map<string, KeyPairRecord>();
  private activeKid = '';
  private rotationTimer: NodeJS.Timeout | null = null;

  async initialize(): Promise<void> {
    await this.generateNewKeyPair();
    this.scheduleRotation();
    log.info('Key manager initialized', { activeKid: this.activeKid });
  }

  private async generateNewKeyPair(): Promise<string> {
    const { privateKey, publicKey } = await generateKeyPair('RS256', {
      modulusLength: 2048,
      extractable: true,
    });

    const kid = `key-v${this.keys.size + 1}-${randomBytes(4).toString('hex')}`;
    const record: KeyPairRecord = {
      kid,
      privateKey,
      publicKey,
      createdAt: Date.now(),
    };

    this.keys.set(kid, record);
    this.activeKid = kid;

    this.evictOldKeys();
    log.info('New key pair generated', { kid, totalKeys: this.keys.size });
    return kid;
  }

  private evictOldKeys(): void {
    const keyList = Array.from(this.keys.entries())
      .sort(([, a], [, b]) => b.createdAt - a.createdAt);

    const toEvict = keyList.slice(config.KEY_RETENTION_COUNT);
    for (const [kid] of toEvict) {
      this.keys.delete(kid);
      log.info('Evicted old key', { kid });
    }
  }

  private scheduleRotation(): void {
    this.rotationTimer = setInterval(async () => {
      log.info('Scheduled key rotation triggered');
      await this.rotate();
    }, config.KEY_ROTATION_INTERVAL_MS);

    this.rotationTimer.unref();
  }

  async rotate(): Promise<string> {
    const oldKid = this.activeKid;
    const newKid = await this.generateNewKeyPair();

    const oldKey = this.keys.get(oldKid);
    if (oldKey) {
      oldKey.rotatedAt = Date.now();
    }

    log.info('Key rotated', { oldKid, newKid });
    return newKid;
  }

  getActiveKey(): KeyPairRecord {
    const key = this.keys.get(this.activeKid);
    if (!key) throw new KeyNotFoundError(this.activeKid);
    return key;
  }

  getKey(kid: string): KeyPairRecord {
    const key = this.keys.get(kid);
    if (!key) throw new KeyNotFoundError(kid);
    return key;
  }

  hasKey(kid: string): boolean {
    return this.keys.has(kid);
  }

  getActiveKid(): string {
    return this.activeKid;
  }

  async buildJWKS(): Promise<JWKSDocument> {
    const keyEntries = await Promise.all(
      Array.from(this.keys.values()).map(async (record) => {
        return publicKeyToJWK(record.publicKey, record.kid);
      }),
    );
    return { keys: keyEntries };
  }

  destroy(): void {
    if (this.rotationTimer) {
      clearInterval(this.rotationTimer);
    }
  }
}

export const keyManager = new KeyManager();
