import type { AuthContext, AuthResult } from '../../shared/types.js';
import { POLICIES, type Policy, type PolicyCondition, type Operator } from './policy.js';
import { createLogger } from '../../shared/logger.js';

const log = createLogger('abac-evaluator');

// ─── Attribute Resolution ─────────────────────────────────────────────────────

function resolveAttribute(ctx: AuthContext, path: string): unknown {
  const parts = path.split('.');
  const root = parts[0];
  const rest = parts.slice(1);

  let obj: unknown;
  if (root === 'user') obj = ctx.user;
  else if (root === 'resource') obj = ctx.resource;
  else if (root === 'env') {
    if (rest[0] === 'hourUTC') return ctx.environment.timestamp.getUTCHours();
    if (rest[0] === 'dayOfWeek') return ctx.environment.timestamp.getUTCDay();
    return undefined;
  } else {
    return undefined;
  }

  for (const key of rest) {
    if (obj === null || obj === undefined) return undefined;
    obj = (obj as Record<string, unknown>)[key];
  }
  return obj;
}

function resolveValue(ctx: AuthContext, raw: unknown): unknown {
  if (raw !== null && typeof raw === 'object' && 'ref' in raw) {
    return resolveAttribute(ctx, (raw as { ref: string }).ref);
  }
  return raw;
}

// ─── Operator Evaluation ──────────────────────────────────────────────────────

function evaluate(actual: unknown, op: Operator, expected: unknown, ctx: AuthContext): boolean {
  const resolved = resolveValue(ctx, expected);

  switch (op) {
    case 'eq':       return actual === resolved;
    case 'neq':      return actual !== resolved;
    case 'gte':      return typeof actual === 'number' && typeof resolved === 'number' && actual >= resolved;
    case 'lte':      return typeof actual === 'number' && typeof resolved === 'number' && actual <= resolved;
    case 'gt':       return typeof actual === 'number' && typeof resolved === 'number' && actual > resolved;
    case 'lt':       return typeof actual === 'number' && typeof resolved === 'number' && actual < resolved;
    case 'in':       return Array.isArray(resolved) && resolved.includes(actual);
    case 'contains': return Array.isArray(actual) && actual.includes(resolved);
    case 'between': {
      if (!Array.isArray(resolved) || resolved.length !== 2) return false;
      const [lo, hi] = resolved as [number, number];
      return typeof actual === 'number' && actual >= lo && actual < hi;
    }
    default:
      return false;
  }
}

function conditionMatches(ctx: AuthContext, condition: PolicyCondition): boolean {
  const actual = resolveAttribute(ctx, condition.attribute);
  return evaluate(actual, condition.operator, condition.value, ctx);
}

// ─── Policy Applicability ─────────────────────────────────────────────────────

function policyApplies(policy: Policy, ctx: AuthContext): boolean {
  const actionMatch =
    policy.actions === '*' || policy.actions.includes(ctx.action);
  const resourceMatch =
    policy.resources === '*' || policy.resources.includes(ctx.resource.type);

  if (!actionMatch || !resourceMatch) return false;

  return policy.conditions.every((c) => conditionMatches(ctx, c));
}

// ─── ABAC Evaluator ───────────────────────────────────────────────────────────

export function evaluateABAC(ctx: AuthContext): AuthResult {
  const applicablePolicies = POLICIES
    .filter((p) => policyApplies(p, ctx))
    .sort((a, b) => b.priority - a.priority);

  const applied = applicablePolicies.map((p) => p.id);

  log.debug('ABAC evaluation', {
    userId: ctx.user.sub,
    action: ctx.action,
    resource: ctx.resource.type,
    appliedPolicies: applied,
  });

  // "Explicit deny wins" — same model as AWS IAM.
  // If ANY matching policy denies, the request is denied.
  // Only if zero denies exist and at least one allow exists is the request allowed.
  // Priority is used only to pick the highest-priority message when multiple
  // policies of the same effect apply.
  const denyPolicies = applicablePolicies.filter((p) => p.effect === 'deny');
  const allowPolicies = applicablePolicies.filter((p) => p.effect === 'allow');

  if (denyPolicies.length > 0) {
    const top = denyPolicies[0]!; // sorted by priority descending
    return {
      decision: 'deny',
      reason: top.description,
      appliedPolicies: applied,
    };
  }

  if (allowPolicies.length > 0) {
    return {
      decision: 'allow',
      reason: allowPolicies[0]!.description,
      appliedPolicies: applied,
    };
  }

  return {
    decision: 'deny',
    reason: 'No matching allow policy found (default deny)',
    appliedPolicies: [],
  };
}
