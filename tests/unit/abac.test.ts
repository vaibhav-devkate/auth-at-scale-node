import { describe, it, expect } from 'vitest';
import { evaluateABAC } from '../../src/authz/abac/evaluator.js';
import type { AuthContext, AccessTokenPayload, Resource } from '../../src/shared/types.js';

function makeContext(overrides: {
  user?: Partial<AccessTokenPayload>;
  resource?: Partial<Resource>;
  hourUTC?: number;
}): AuthContext {
  const user: AccessTokenPayload = {
    sub: 'usr_001',
    email: 'alice@example.com',
    name: 'Alice Admin',
    roles: ['admin'],
    department: 'engineering',
    clearance: 5,
    scope: 'openid profile email',
    iss: 'http://localhost:3000',
    aud: ['gateway'],
    jti: 'test-jti',
    iat: Math.floor(Date.now() / 1000),
    exp: Math.floor(Date.now() / 1000) + 900,
    ...overrides.user,
  };

  const resource: Resource = {
    type: 'data',
    sensitivity: 2,
    department: 'engineering',
    ...overrides.resource,
  };

  const timestamp = new Date();
  if (overrides.hourUTC !== undefined) {
    timestamp.setUTCHours(overrides.hourUTC, 0, 0, 0);
  }

  return {
    user,
    action: 'read',
    resource,
    environment: { ipAddress: '127.0.0.1', timestamp },
  };
}

describe('ABAC clearance policy', () => {
  it('allows access when clearance >= sensitivity', () => {
    const ctx = makeContext({ user: { clearance: 3 }, resource: { sensitivity: 3 } });
    const result = evaluateABAC(ctx);
    expect(result.decision).toBe('allow');
  });

  it('denies access when clearance < sensitivity', () => {
    const ctx = makeContext({ user: { clearance: 2 }, resource: { sensitivity: 5 } });
    const result = evaluateABAC(ctx);
    expect(result.decision).toBe('deny');
    expect(result.reason).toContain('clearance');
  });

  it('allows clearance 1 for sensitivity 1', () => {
    const ctx = makeContext({ user: { clearance: 1 }, resource: { sensitivity: 1 } });
    const result = evaluateABAC(ctx);
    expect(result.decision).toBe('allow');
  });
});

describe('ABAC maintenance window policy', () => {
  it('denies write during maintenance window (02:00-04:00 UTC)', () => {
    const ctx = makeContext({ hourUTC: 3 });
    ctx.action = 'write';
    const result = evaluateABAC(ctx);
    expect(result.decision).toBe('deny');
    expect(result.reason.toLowerCase()).toContain('maintenance');
  });

  it('allows write outside maintenance window', () => {
    const ctx = makeContext({ hourUTC: 10 });
    ctx.action = 'write';
    const result = evaluateABAC(ctx);
    expect(result.decision).toBe('allow');
  });

  it('allows read during maintenance window', () => {
    const ctx = makeContext({ hourUTC: 2 });
    ctx.action = 'read';
    const result = evaluateABAC(ctx);
    // Read is not blocked by maintenance window policy
    expect(result.decision).toBe('allow');
  });
});

describe('ABAC department policy', () => {
  it('denies non-engineering user writing to engineering resource', () => {
    const ctx = makeContext({
      user: { department: 'marketing', clearance: 3, roles: ['editor'] },
      resource: { type: 'resource', sensitivity: 2, department: 'engineering' },
    });
    ctx.action = 'write';
    const result = evaluateABAC(ctx);
    expect(result.decision).toBe('deny');
  });

  it('allows engineering user writing to engineering resource', () => {
    const ctx = makeContext({
      user: { department: 'engineering', clearance: 4 },
      resource: { type: 'resource', sensitivity: 2, department: 'engineering' },
    });
    ctx.action = 'write';
    const result = evaluateABAC(ctx);
    expect(result.decision).toBe('allow');
  });
});

describe('ABAC sales department policy', () => {
  it('denies sales user access to sensitivity-4+ resources', () => {
    const ctx = makeContext({
      user: { department: 'sales', clearance: 4, roles: ['editor'] },
      resource: { type: 'report', sensitivity: 4 },
    });
    const result = evaluateABAC(ctx);
    expect(result.decision).toBe('deny');
  });

  it('allows sales user access to sensitivity-3 resources', () => {
    const ctx = makeContext({
      user: { department: 'sales', clearance: 3, roles: ['viewer'] },
      resource: { type: 'report', sensitivity: 3 },
    });
    const result = evaluateABAC(ctx);
    expect(result.decision).toBe('allow');
  });
});

describe('ABAC admin panel policy', () => {
  it('denies admin panel to clearance < 4', () => {
    const ctx = makeContext({
      user: { clearance: 3, roles: ['admin'] },
      resource: { type: 'admin-panel', sensitivity: 5 },
    });
    ctx.action = 'admin';
    const result = evaluateABAC(ctx);
    expect(result.decision).toBe('deny');
  });

  it('allows admin panel to clearance >= 4 (and >= sensitivity)', () => {
    const ctx = makeContext({
      user: { clearance: 5, roles: ['admin'] },  // must satisfy both clearance-4 rule AND sensitivity check
      resource: { type: 'admin-panel', sensitivity: 4 },
    });
    ctx.action = 'admin';
    const result = evaluateABAC(ctx);
    expect(result.decision).toBe('allow');
  });
});
