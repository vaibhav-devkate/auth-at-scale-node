import type { Router, Request, Response } from 'express';
import { Router as createRouter } from 'express';
import { keyManager } from './key-manager.js';
import { createLogger } from '../../shared/logger.js';

const log = createLogger('jwks');

export const jwksRouter: Router = createRouter();

jwksRouter.get('/.well-known/jwks.json', async (_req: Request, res: Response) => {
  try {
    const jwks = await keyManager.buildJWKS();
    res
      .setHeader('Content-Type', 'application/json')
      .setHeader('Cache-Control', 'public, max-age=300')
      .json(jwks);
  } catch (err) {
    log.error('Failed to build JWKS', { err });
    res.status(500).json({ error: 'INTERNAL_ERROR', message: 'Failed to retrieve JWKS' });
  }
});

// Admin: manually trigger key rotation (in production, protect with an admin token)
jwksRouter.post('/auth/rotate-keys', async (_req: Request, res: Response) => {
  try {
    const newKid = await keyManager.rotate();
    const jwks = await keyManager.buildJWKS();
    log.info('Manual key rotation completed', { newKid });
    res.json({ message: 'Key rotation successful', activeKid: newKid, keys: jwks.keys.length });
  } catch (err) {
    log.error('Key rotation failed', { err });
    res.status(500).json({ error: 'ROTATION_FAILED' });
  }
});
