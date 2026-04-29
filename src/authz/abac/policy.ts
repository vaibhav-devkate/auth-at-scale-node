import type { Action } from '../../shared/types.js';

// ─── Policy DSL ───────────────────────────────────────────────────────────────

export type Operator = 'eq' | 'neq' | 'gte' | 'lte' | 'gt' | 'lt' | 'in' | 'contains' | 'between';
export type Effect = 'allow' | 'deny';

export interface PolicyCondition {
  attribute: string;   // dot-path: 'user.clearance', 'resource.sensitivity', 'env.hourUTC'
  operator: Operator;
  value: unknown;
}

export interface Policy {
  id: string;
  description: string;
  effect: Effect;
  actions: Action[] | '*';
  resources: string[] | '*';   // resource types
  conditions: PolicyCondition[];
  priority: number;            // higher priority evaluated first; deny at same priority wins
}

// ─── Policy Definitions ───────────────────────────────────────────────────────

export const POLICIES: Policy[] = [
  {
    id: 'pol-clearance-sensitivity',
    description: 'User clearance must be >= resource sensitivity for access',
    effect: 'allow',
    actions: '*',
    resources: '*',
    conditions: [
      { attribute: 'user.clearance', operator: 'gte', value: { ref: 'resource.sensitivity' } },
    ],
    priority: 100,
  },

  {
    id: 'pol-deny-insufficient-clearance',
    description: 'Deny access when user clearance < resource sensitivity',
    effect: 'deny',
    actions: '*',
    resources: '*',
    conditions: [
      { attribute: 'user.clearance', operator: 'lt', value: { ref: 'resource.sensitivity' } },
    ],
    priority: 110,  // higher priority: deny wins
  },

  {
    id: 'pol-engineering-only-resource',
    description: 'Non-engineering users can read but not write engineering department resources',
    effect: 'deny',
    actions: ['write', 'delete'],
    resources: ['resource', 'data'],
    conditions: [
      { attribute: 'resource.department', operator: 'eq', value: 'engineering' },
      { attribute: 'user.department', operator: 'neq', value: 'engineering' },
    ],
    priority: 90,
  },

  {
    id: 'pol-maintenance-window-deny',
    description: 'Deny all write/delete during maintenance window (02:00-04:00 UTC)',
    effect: 'deny',
    actions: ['write', 'delete', 'admin'],
    resources: '*',
    conditions: [
      { attribute: 'env.hourUTC', operator: 'between', value: [2, 4] },
    ],
    priority: 120,
  },

  {
    id: 'pol-admin-panel-clearance',
    description: 'Admin panel requires clearance >= 4',
    effect: 'deny',
    actions: ['admin', 'read', 'write'],
    resources: ['admin-panel'],
    conditions: [
      { attribute: 'user.clearance', operator: 'lt', value: 4 },
    ],
    priority: 130,
  },

  {
    id: 'pol-sales-no-sensitive',
    description: 'Sales department cannot access sensitivity-5 resources',
    effect: 'deny',
    actions: '*',
    resources: ['report', 'data'],
    conditions: [
      { attribute: 'user.department', operator: 'eq', value: 'sales' },
      { attribute: 'resource.sensitivity', operator: 'gte', value: 4 },
    ],
    priority: 100,
  },
];
