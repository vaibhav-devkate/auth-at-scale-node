import 'dotenv/config';
import express from 'express';
import type { Request, Response, NextFunction } from 'express';
import { config } from '../../shared/config.js';
import { createLogger } from '../../shared/logger.js';
import { publicKeyCache } from '../../gateway/public-key-cache.js';
import { jwtValidator } from '../../gateway/middleware/jwt-validator.js';
import { rbacMiddleware } from '../../authz/rbac/middleware.js';
import { isAuthError } from '../../shared/errors.js';

const log = createLogger('service-a');

const app = express();
app.use(express.json());
app.set('trust proxy', 1);

// Each service validates JWT independently using the shared JWKS cache.
// This means no single point of failure: even if the gateway is down,
// services can still validate tokens directly using the IdP's public keys.

app.get('/health', (_req, res) => {
  res.json({ status: 'ok', service: 'service-a', timestamp: new Date().toISOString() });
});

// Internal routes — in production these would be behind a service mesh
// (mTLS) and not exposed publicly. JWT validation here is defense-in-depth.
app.get(
  '/internal/data',
  jwtValidator,
  rbacMiddleware(['viewer', 'editor', 'admin']),
  (req: Request, res: Response) => {
    // Forward the JWT downstream in headers so called services can validate it too
    res.setHeader('X-User-Id', req.user!.sub);
    res.setHeader('X-User-Roles', req.user!.roles.join(','));

    res.json({
      service: 'service-a',
      endpoint: 'data',
      user: {
        id: req.user!.sub,
        email: req.user!.email,
        department: req.user!.department,
        clearance: req.user!.clearance,
      },
      records: [
        { id: 1, name: 'Widget A', sensitivity: 2, department: 'engineering' },
        { id: 2, name: 'Widget B', sensitivity: 1, department: 'marketing' },
      ],
    });
  },
);

app.post(
  '/internal/resource',
  jwtValidator,
  rbacMiddleware(['editor', 'admin']),
  (req: Request, res: Response) => {
    log.info('Resource created', { userId: req.user!.sub, body: req.body });
    res.status(201).json({
      service: 'service-a',
      created: true,
      resourceId: `res_${Date.now()}`,
      createdBy: req.user!.sub,
    });
  },
);

app.delete(
  '/internal/resource/:id',
  jwtValidator,
  rbacMiddleware(['admin']),
  (req: Request, res: Response) => {
    log.info('Resource deleted', { userId: req.user!.sub, resourceId: req.params['id'] });
    res.json({ service: 'service-a', deleted: req.params['id'] });
  },
);

app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
  if (isAuthError(err)) {
    return res.status(err.statusCode).json(err.toJSON());
  }
  log.error('Unhandled error', { err });
  return res.status(500).json({ error: 'INTERNAL_ERROR' });
});

async function start() {
  await publicKeyCache.initialize();

  const server = app.listen(config.SERVICE_A_PORT, () => {
    log.info(`Service A listening on port ${config.SERVICE_A_PORT}`);
  });

  process.on('SIGTERM', () => server.close(() => process.exit(0)));
  process.on('SIGINT', () => server.close(() => process.exit(0)));
}

start().catch((err) => {
  log.error('Failed to start Service A', { err });
  process.exit(1);
});

export default app;
