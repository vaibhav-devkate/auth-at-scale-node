// ─── JWT Claims ───────────────────────────────────────────────────────────────
import type { KeyLike } from 'jose';

export interface AccessTokenPayload {
  sub: string;           // user ID
  email: string;
  name: string;
  roles: Role[];
  department: string;
  clearance: number;     // 1-5 sensitivity clearance level
  scope: string;
  iss: string;           // issuer
  aud: string[];         // audience
  iat: number;
  exp: number;
  jti: string;           // unique token ID (for blocklist)
}

export interface RefreshTokenRecord {
  userId: string;
  sub: string;
  email: string;
  sessionId: string;
  family: string;        // rotation family — detect reuse attacks
  jti: string;
  createdAt: number;
  expiresAt: number;
}

export interface IDTokenPayload {
  sub: string;
  email: string;
  name: string;
  iss: string;
  aud: string;
  iat: number;
  exp: number;
  nonce?: string;
}

// ─── Users ────────────────────────────────────────────────────────────────────

export type Role = 'admin' | 'editor' | 'viewer';

export interface User {
  id: string;
  email: string;
  passwordHash: string;   // bcrypt in production; plain for demo
  name: string;
  roles: Role[];
  department: string;
  clearance: number;      // 1 = public, 5 = top secret
  active: boolean;
}

// ─── Authorization ────────────────────────────────────────────────────────────

export type Action =
  | 'read'
  | 'write'
  | 'delete'
  | 'admin'
  | 'publish'
  | 'approve';

export interface Resource {
  type: string;
  id?: string;
  sensitivity: number;   // 1-5
  department?: string;
  ownerId?: string;
}

export interface AuthContext {
  user: AccessTokenPayload;
  action: Action;
  resource: Resource;
  environment: EnvironmentContext;
}

export interface EnvironmentContext {
  ipAddress: string;
  userAgent?: string;
  timestamp: Date;
}

export type AuthDecision = 'allow' | 'deny';

export interface AuthResult {
  decision: AuthDecision;
  reason: string;
  appliedPolicies: string[];
}

// ─── JWKS ─────────────────────────────────────────────────────────────────────

export interface JWK {
  kty: string;
  use: string;
  alg: string;
  kid: string;
  n: string;
  e: string;
}

export interface JWKSDocument {
  keys: JWK[];
}

export interface KeyPairRecord {
  kid: string;
  privateKey: KeyLike;
  publicKey: KeyLike;
  createdAt: number;
  rotatedAt?: number;
}

// ─── HTTP ─────────────────────────────────────────────────────────────────────

export interface AuthenticatedRequest extends Request {
  user: AccessTokenPayload;
  tokenJti: string;
}
