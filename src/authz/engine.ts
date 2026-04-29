import { evaluateABAC } from './abac/evaluator.js';
import { getPermissionRule } from './rbac/permissions.js';
import { hasAnyRole } from './rbac/roles.js';
import { createLogger } from '../shared/logger.js';
import type { AccessTokenPayload, Action, Resource, AuthResult, EnvironmentContext } from '../shared/types.js';

const log = createLogger('authz-engine');

/**
 * Unified authorization engine wrapping both RBAC and ABAC.
 *
 * Evaluation order:
 *   1. RBAC: check if user's role(s) include the minimum required role for
 *      this resource:action combination. Fast path — O(1) map lookup.
 *   2. ABAC: evaluate contextual policies (clearance, department, time-of-day).
 *      Only runs if RBAC passes — avoids evaluating complex policies for
 *      obviously-denied requests.
 *
 * A request is allowed only if BOTH RBAC and ABAC grant access.
 */
class AuthorizationEngine {
  async can(
    user: AccessTokenPayload,
    action: Action,
    resource: Resource,
    envOverride?: Partial<EnvironmentContext>,
  ): Promise<AuthResult> {
    const environment: EnvironmentContext = {
      ipAddress: '',
      timestamp: new Date(),
      ...envOverride,
    };

    // ── Step 1: RBAC ─────────────────────────────────────────────────────────
    const rule = getPermissionRule(resource.type, action);

    if (!rule) {
      // No explicit permission defined — default deny
      log.warn('No permission rule defined', { resource: resource.type, action });
      return {
        decision: 'deny',
        reason: `No permission rule for ${resource.type}:${action}`,
        appliedPolicies: [],
      };
    }

    const rbacAllowed = hasAnyRole(user.roles, rule.roles);
    if (!rbacAllowed) {
      log.debug('RBAC denied', { userId: user.sub, action, resource: resource.type, required: rule.roles });
      return {
        decision: 'deny',
        reason: `Role requirement not met: requires [${rule.roles.join(', ')}]`,
        appliedPolicies: ['rbac-role-check'],
      };
    }

    if (rule.minClearance !== undefined && user.clearance < rule.minClearance) {
      return {
        decision: 'deny',
        reason: `Clearance ${user.clearance} below required minimum ${rule.minClearance}`,
        appliedPolicies: ['rbac-clearance-check'],
      };
    }

    // ── Step 2: ABAC ─────────────────────────────────────────────────────────
    const abacResult = evaluateABAC({ user, action, resource, environment });

    if (abacResult.decision === 'deny') {
      log.info('ABAC denied after RBAC pass', {
        userId: user.sub,
        action,
        resource: resource.type,
        reason: abacResult.reason,
      });
    }

    return abacResult;
  }
}

export const authorizationEngine = new AuthorizationEngine();
