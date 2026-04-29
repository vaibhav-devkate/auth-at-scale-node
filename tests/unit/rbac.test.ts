import { describe, it, expect } from 'vitest';
import { expandRoles, hasRole, hasAnyRole } from '../../src/authz/rbac/roles.js';
import { getPermissionRule } from '../../src/authz/rbac/permissions.js';

describe('expandRoles', () => {
  it('expands admin to all roles', () => {
    const expanded = expandRoles(['admin']);
    expect(expanded.has('admin')).toBe(true);
    expect(expanded.has('editor')).toBe(true);
    expect(expanded.has('viewer')).toBe(true);
  });

  it('expands editor to editor and viewer', () => {
    const expanded = expandRoles(['editor']);
    expect(expanded.has('admin')).toBe(false);
    expect(expanded.has('editor')).toBe(true);
    expect(expanded.has('viewer')).toBe(true);
  });

  it('expands viewer to only viewer', () => {
    const expanded = expandRoles(['viewer']);
    expect(expanded.has('admin')).toBe(false);
    expect(expanded.has('editor')).toBe(false);
    expect(expanded.has('viewer')).toBe(true);
  });

  it('handles multiple assigned roles', () => {
    const expanded = expandRoles(['editor', 'viewer']);
    expect(expanded.has('editor')).toBe(true);
    expect(expanded.has('viewer')).toBe(true);
    expect(expanded.has('admin')).toBe(false);
  });
});

describe('hasRole', () => {
  it('admin has all roles', () => {
    expect(hasRole(['admin'], 'admin')).toBe(true);
    expect(hasRole(['admin'], 'editor')).toBe(true);
    expect(hasRole(['admin'], 'viewer')).toBe(true);
  });

  it('viewer does not have admin or editor', () => {
    expect(hasRole(['viewer'], 'admin')).toBe(false);
    expect(hasRole(['viewer'], 'editor')).toBe(false);
    expect(hasRole(['viewer'], 'viewer')).toBe(true);
  });
});

describe('hasAnyRole', () => {
  it('returns true when user has at least one of the required roles', () => {
    expect(hasAnyRole(['viewer'], ['viewer', 'editor', 'admin'])).toBe(true);
    expect(hasAnyRole(['editor'], ['editor', 'admin'])).toBe(true);
  });

  it('returns false when user has none of the required roles', () => {
    expect(hasAnyRole(['viewer'], ['admin'])).toBe(false);
    expect(hasAnyRole(['viewer'], ['editor', 'admin'])).toBe(false);
  });
});

describe('PERMISSION_MAP', () => {
  it('data:read allows viewer', () => {
    const rule = getPermissionRule('data', 'read');
    expect(rule).not.toBeNull();
    expect(rule!.roles).toContain('viewer');
  });

  it('data:delete requires admin', () => {
    const rule = getPermissionRule('data', 'delete');
    expect(rule).not.toBeNull();
    expect(rule!.roles).toEqual(['admin']);
  });

  it('report:write requires editor or admin', () => {
    const rule = getPermissionRule('report', 'write');
    expect(rule).not.toBeNull();
    expect(rule!.roles).toContain('editor');
    expect(rule!.roles).not.toContain('viewer');
  });

  it('admin-panel:admin requires clearance >= 4', () => {
    const rule = getPermissionRule('admin-panel', 'admin');
    expect(rule).not.toBeNull();
    expect(rule!.minClearance).toBe(4);
  });

  it('returns null for undefined permission', () => {
    const rule = getPermissionRule('nonexistent', 'read');
    expect(rule).toBeNull();
  });
});
