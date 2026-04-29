import 'dotenv/config';
import express from 'express';
import type { Request, Response, NextFunction } from 'express';
import { config } from '../shared/config.js';
import { createLogger } from '../shared/logger.js';
import { publicKeyCache } from './public-key-cache.js';
import { jwtValidator } from './middleware/jwt-validator.js';
import { globalRateLimiter, perUserRateLimiter } from './middleware/rate-limiter.js';
import { blocklistCheck } from './middleware/blocklist.js';
import { authorizationEngine } from '../authz/engine.js';
import { rbacMiddleware } from '../authz/rbac/middleware.js';
import { isAuthError } from '../shared/errors.js';
import type { Resource } from '../shared/types.js';

const log = createLogger('gateway');

const app = express();
app.use(express.json());
app.set('trust proxy', 1);

// ─── Security headers ─────────────────────────────────────────────────────────
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  next();
});

// ─── Global rate limiter (unauthenticated requests) ───────────────────────────
app.use(globalRateLimiter);

// ─── Health ───────────────────────────────────────────────────────────────────
app.get('/health', (_req, res) => {
  res.json({
    status: 'ok',
    service: 'gateway',
    cacheStats: publicKeyCache.getCacheStats(),
    timestamp: new Date().toISOString(),
  });
});

// ─── Protected routes — JWT + blocklist + per-user rate limit ─────────────────
const protected_ = express.Router();
protected_.use(jwtValidator);
protected_.use(blocklistCheck);
protected_.use(perUserRateLimiter);

// ─── Service A routes ─────────────────────────────────────────────────────────
protected_.get(
  '/api/service-a/data',
  rbacMiddleware(['viewer', 'editor', 'admin']),
  async (req: Request, res: Response) => {
    const resource: Resource = { type: 'data', sensitivity: 2 };
    const result = await authorizationEngine.can(req.user!, 'read', resource);

    if (result.decision === 'deny') {
      return res.status(403).json({ error: 'FORBIDDEN', reason: result.reason });
    }

    return res.json({
      service: 'service-a',
      data: { records: [{ id: 1, value: 'sample data' }] },
      user: { id: req.user?.sub, email: req.user?.email, roles: req.user?.roles },
    });
  },
);

protected_.post(
  '/api/service-a/resource',
  rbacMiddleware(['editor', 'admin']),
  async (req: Request, res: Response) => {
    const resource: Resource = {
      type: 'resource',
      sensitivity: 3,
      department: req.user?.department,
    };
    const result = await authorizationEngine.can(req.user!, 'write', resource);

    if (result.decision === 'deny') {
      return res.status(403).json({ error: 'FORBIDDEN', reason: result.reason });
    }

    return res.status(201).json({ service: 'service-a', created: true, body: req.body });
  },
);

protected_.delete(
  '/api/service-a/resource/:id',
  rbacMiddleware(['admin']),
  async (req: Request, res: Response) => {
    const resource: Resource = { type: 'resource', id: req.params['id'], sensitivity: 4 };
    const result = await authorizationEngine.can(req.user!, 'delete', resource);

    if (result.decision === 'deny') {
      return res.status(403).json({ error: 'FORBIDDEN', reason: result.reason });
    }

    return res.json({ service: 'service-a', deleted: req.params['id'] });
  },
);

// ─── Service B routes ─────────────────────────────────────────────────────────
protected_.get(
  '/api/service-b/reports',
  rbacMiddleware(['viewer', 'editor', 'admin']),
  async (req: Request, res: Response) => {
    const resource: Resource = { type: 'report', sensitivity: 2 };
    const result = await authorizationEngine.can(req.user!, 'read', resource);

    if (result.decision === 'deny') {
      return res.status(403).json({ error: 'FORBIDDEN', reason: result.reason });
    }

    return res.json({
      service: 'service-b',
      reports: [{ id: 'r1', title: 'Q4 Report', department: req.user?.department }],
    });
  },
);

protected_.get(
  '/api/service-b/reports/sensitive',
  rbacMiddleware(['editor', 'admin']),
  async (req: Request, res: Response) => {
    const resource: Resource = { type: 'report', sensitivity: 5, department: 'engineering' };
    const result = await authorizationEngine.can(req.user!, 'read', resource);

    if (result.decision === 'deny') {
      return res.status(403).json({ error: 'FORBIDDEN', reason: result.reason });
    }

    return res.json({ service: 'service-b', reports: [{ id: 'r99', classification: 'TOP_SECRET' }] });
  },
);

protected_.delete(
  '/api/service-b/reports/:id',
  rbacMiddleware(['admin']),
  async (req: Request, res: Response) => {
    return res.json({ service: 'service-b', deleted: req.params['id'] });
  },
);

// ─── Admin-only ABAC-heavy route ──────────────────────────────────────────────
protected_.get(
  '/api/admin/dashboard',
  rbacMiddleware(['admin']),
  async (req: Request, res: Response) => {
    const resource: Resource = { type: 'admin-panel', sensitivity: 5 };
    const result = await authorizationEngine.can(req.user!, 'admin', resource);

    if (result.decision === 'deny') {
      return res.status(403).json({ error: 'FORBIDDEN', reason: result.reason });
    }

    return res.json({
      dashboard: 'admin',
      appliedPolicies: result.appliedPolicies,
      cacheStats: publicKeyCache.getCacheStats(),
    });
  },
);

app.use(protected_);

// ─── Error handler ────────────────────────────────────────────────────────────
app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
  if (isAuthError(err)) {
    return res.status(err.statusCode).json(err.toJSON());
  }
  log.error('Unhandled error', { err });
  return res.status(500).json({ error: 'INTERNAL_ERROR' });
});

async function start() {
  await publicKeyCache.initialize();

  const server = app.listen(config.GATEWAY_PORT, () => {
    log.info(`Gateway listening on port ${config.GATEWAY_PORT}`);
  });

  const shutdown = async () => {
    log.info('Shutting down gateway...');
    publicKeyCache.destroy();
    server.close(() => process.exit(0));
  };

  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}

start().catch((err) => {
  log.error('Failed to start gateway', { err });
  process.exit(1);
});

export default app;
