import type { Request, Response, NextFunction } from 'express';
import { hasAnyRole } from './roles.js';
import { createLogger } from '../../shared/logger.js';
import { ForbiddenError, UnauthorizedError } from '../../shared/errors.js';
import type { Role } from '../../shared/types.js';

const log = createLogger('rbac-middleware');

/**
 * Express middleware factory for role-based access control.
 * Place AFTER jwtValidator so req.user is populated.
 *
 * Usage: rbacMiddleware(['editor', 'admin'])
 */
export function rbacMiddleware(allowedRoles: Role[]) {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (!req.user) {
      res.status(401).json(new UnauthorizedError().toJSON());
      return;
    }

    const userRoles = req.user.roles ?? [];
    const allowed = hasAnyRole(userRoles, allowedRoles);

    if (!allowed) {
      log.warn('RBAC denied', {
        userId: req.user.sub,
        userRoles,
        requiredRoles: allowedRoles,
        path: req.path,
        method: req.method,
      });
      res.status(403).json(new ForbiddenError(
        `Requires one of: [${allowedRoles.join(', ')}]. User has: [${userRoles.join(', ')}]`,
      ).toJSON());
      return;
    }

    next();
  };
}
