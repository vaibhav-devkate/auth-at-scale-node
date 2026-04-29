import 'dotenv/config';
import express from 'express';
import type { Request, Response, NextFunction } from 'express';
import { config } from '../../shared/config.js';
import { createLogger } from '../../shared/logger.js';
import { publicKeyCache } from '../../gateway/public-key-cache.js';
import { jwtValidator } from '../../gateway/middleware/jwt-validator.js';
import { rbacMiddleware } from '../../authz/rbac/middleware.js';
import { authorizationEngine } from '../../authz/engine.js';
import { isAuthError } from '../../shared/errors.js';
import type { Resource } from '../../shared/types.js';

const log = createLogger('service-b');

const app = express();
app.use(express.json());
app.set('trust proxy', 1);

app.get('/health', (_req, res) => {
  res.json({ status: 'ok', service: 'service-b', timestamp: new Date().toISOString() });
});

// Service B demonstrates using the full authorization engine (RBAC + ABAC)
// at the service layer, not just role checks — defense in depth.

app.get(
  '/internal/reports',
  jwtValidator,
  rbacMiddleware(['viewer', 'editor', 'admin']),
  async (req: Request, res: Response) => {
    const resource: Resource = { type: 'report', sensitivity: 2 };
    const result = await authorizationEngine.can(req.user!, 'read', resource);

    if (result.decision === 'deny') {
      return res.status(403).json({ error: 'FORBIDDEN', reason: result.reason });
    }

    return res.json({
      service: 'service-b',
      reports: [
        { id: 'r1', title: 'Q4 Marketing Report', department: 'marketing', sensitivity: 2 },
        { id: 'r2', title: 'Sales Pipeline', department: 'sales', sensitivity: 1 },
      ],
      generatedFor: req.user!.sub,
    });
  },
);

app.get(
  '/internal/reports/sensitive',
  jwtValidator,
  rbacMiddleware(['editor', 'admin']),
  async (req: Request, res: Response) => {
    const resource: Resource = { type: 'report', sensitivity: 5, department: 'engineering' };
    const result = await authorizationEngine.can(req.user!, 'read', resource);

    if (result.decision === 'deny') {
      return res.status(403).json({
        error: 'FORBIDDEN',
        reason: result.reason,
        appliedPolicies: result.appliedPolicies,
      });
    }

    return res.json({
      service: 'service-b',
      classification: 'CONFIDENTIAL',
      reports: [{ id: 'r99', title: 'Infra Security Audit', sensitivity: 5 }],
    });
  },
);

app.post(
  '/internal/reports',
  jwtValidator,
  rbacMiddleware(['editor', 'admin']),
  async (req: Request, res: Response) => {
    const resource: Resource = { type: 'report', sensitivity: 3, department: req.user!.department };
    const result = await authorizationEngine.can(req.user!, 'write', resource);

    if (result.decision === 'deny') {
      return res.status(403).json({ error: 'FORBIDDEN', reason: result.reason });
    }

    return res.status(201).json({
      service: 'service-b',
      reportId: `rpt_${Date.now()}`,
      createdBy: req.user!.sub,
    });
  },
);

app.delete(
  '/internal/reports/:id',
  jwtValidator,
  rbacMiddleware(['admin']),
  (req: Request, res: Response) => {
    log.info('Report deleted', { userId: req.user!.sub, reportId: req.params['id'] });
    return res.json({ service: 'service-b', deleted: req.params['id'] });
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

  const server = app.listen(config.SERVICE_B_PORT, () => {
    log.info(`Service B listening on port ${config.SERVICE_B_PORT}`);
  });

  process.on('SIGTERM', () => server.close(() => process.exit(0)));
  process.on('SIGINT', () => server.close(() => process.exit(0)));
}

start().catch((err) => {
  log.error('Failed to start Service B', { err });
  process.exit(1);
});

export default app;
