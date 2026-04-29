import 'dotenv/config';
import express from 'express';
import { config } from '../shared/config.js';
import { createLogger } from '../shared/logger.js';
import { keyManager } from './keys/key-manager.js';
import { jwksRouter } from './keys/jwks.js';
import { authRouter } from './routes/auth.js';
import { isAuthError } from '../shared/errors.js';
import type { Request, Response, NextFunction } from 'express';

const log = createLogger('idp');

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: false }));

// Trust proxy for correct IP in rate limiting when behind nginx/load balancer
app.set('trust proxy', 1);

app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  next();
});

app.use('/', jwksRouter);
app.use('/auth', authRouter);

app.get('/health', (_req, res) => {
  res.json({
    status: 'ok',
    service: 'idp',
    activeKid: keyManager.getActiveKid(),
    timestamp: new Date().toISOString(),
  });
});

// Global error handler
app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
  if (isAuthError(err)) {
    return res.status(err.statusCode).json(err.toJSON());
  }
  log.error('Unhandled error', { err });
  return res.status(500).json({ error: 'INTERNAL_ERROR', message: 'An unexpected error occurred' });
});

async function start() {
  await keyManager.initialize();

  const server = app.listen(config.IDP_PORT, () => {
    log.info(`IdP listening on port ${config.IDP_PORT}`, {
      issuer: config.IDP_ISSUER,
      activeKid: keyManager.getActiveKid(),
    });
  });

  const shutdown = async () => {
    log.info('Shutting down IdP...');
    keyManager.destroy();
    server.close(() => process.exit(0));
  };

  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}

start().catch((err) => {
  log.error('Failed to start IdP', { err });
  process.exit(1);
});

export default app;
