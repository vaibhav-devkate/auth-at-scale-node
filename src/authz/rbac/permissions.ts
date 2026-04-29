import type { Role, Action } from '../../shared/types.js';

export interface PermissionRule {
  roles: Role[];
  minClearance?: number;
}

// resource-type:action → permission rule
export const PERMISSION_MAP: Record<string, PermissionRule> = {
  'data:read':             { roles: ['viewer', 'editor', 'admin'] },
  'data:write':            { roles: ['editor', 'admin'] },
  'data:delete':           { roles: ['admin'] },

  'resource:read':         { roles: ['viewer', 'editor', 'admin'] },
  'resource:write':        { roles: ['editor', 'admin'] },
  'resource:delete':       { roles: ['admin'] },

  'report:read':           { roles: ['viewer', 'editor', 'admin'] },
  'report:write':          { roles: ['editor', 'admin'] },
  'report:delete':         { roles: ['admin'] },
  'report:publish':        { roles: ['admin'] },

  'admin-panel:admin':     { roles: ['admin'], minClearance: 4 },
  'admin-panel:read':      { roles: ['admin'] },

  'user:read':             { roles: ['admin'] },
  'user:write':            { roles: ['admin'] },
  'user:delete':           { roles: ['admin'] },
};

export function getPermissionRule(
  resourceType: string,
  action: Action,
): PermissionRule | null {
  return PERMISSION_MAP[`${resourceType}:${action}`] ?? null;
}
