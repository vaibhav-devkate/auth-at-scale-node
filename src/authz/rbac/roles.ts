import type { Role, Action } from '../../shared/types.js';

/**
 * Role hierarchy: admin inherits all editor permissions,
 * editor inherits all viewer permissions.
 *
 * This means a check for 'viewer' passes for all three roles,
 * a check for 'editor' passes for admin and editor, etc.
 */
export const ROLE_HIERARCHY: Record<Role, Role[]> = {
  admin: ['admin', 'editor', 'viewer'],
  editor: ['editor', 'viewer'],
  viewer: ['viewer'],
};

/**
 * Returns all roles that a user effectively has, including inherited roles.
 */
export function expandRoles(assignedRoles: Role[]): Set<Role> {
  const expanded = new Set<Role>();
  for (const role of assignedRoles) {
    const inherited = ROLE_HIERARCHY[role] ?? [];
    for (const r of inherited) {
      expanded.add(r);
    }
  }
  return expanded;
}

export function hasRole(userRoles: Role[], requiredRole: Role): boolean {
  const expanded = expandRoles(userRoles);
  return expanded.has(requiredRole);
}

export function hasAnyRole(userRoles: Role[], requiredRoles: Role[]): boolean {
  const expanded = expandRoles(userRoles);
  return requiredRoles.some((r) => expanded.has(r));
}
