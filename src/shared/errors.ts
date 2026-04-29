export class AuthError extends Error {
  readonly statusCode: number;
  readonly code: string;

  constructor(message: string, statusCode: number, code: string) {
    super(message);
    this.name = this.constructor.name;
    this.statusCode = statusCode;
    this.code = code;
    Error.captureStackTrace(this, this.constructor);
  }

  toJSON() {
    return { error: this.code, message: this.message };
  }
}

export class TokenExpiredError extends AuthError {
  constructor(message = 'Token has expired') {
    super(message, 401, 'TOKEN_EXPIRED');
  }
}

export class TokenInvalidError extends AuthError {
  constructor(message = 'Token is invalid') {
    super(message, 401, 'TOKEN_INVALID');
  }
}

export class TokenRevokedError extends AuthError {
  constructor(message = 'Token has been revoked') {
    super(message, 401, 'TOKEN_REVOKED');
  }
}

export class TokenMissingError extends AuthError {
  constructor(message = 'Authorization token is required') {
    super(message, 401, 'TOKEN_MISSING');
  }
}

export class RefreshTokenInvalidError extends AuthError {
  constructor(message = 'Refresh token is invalid or expired') {
    super(message, 401, 'REFRESH_TOKEN_INVALID');
  }
}

export class RefreshTokenReuseError extends AuthError {
  constructor(message = 'Refresh token reuse detected — session revoked') {
    super(message, 401, 'REFRESH_TOKEN_REUSE');
  }
}

export class UnauthorizedError extends AuthError {
  constructor(message = 'Authentication required') {
    super(message, 401, 'UNAUTHORIZED');
  }
}

export class ForbiddenError extends AuthError {
  constructor(message = 'Insufficient permissions') {
    super(message, 403, 'FORBIDDEN');
  }
}

export class RateLimitError extends AuthError {
  constructor(message = 'Too many requests') {
    super(message, 429, 'RATE_LIMIT_EXCEEDED');
  }
}

export class InvalidCredentialsError extends AuthError {
  constructor(message = 'Invalid email or password') {
    super(message, 401, 'INVALID_CREDENTIALS');
  }
}

export class UserNotFoundError extends AuthError {
  constructor(message = 'User not found') {
    super(message, 404, 'USER_NOT_FOUND');
  }
}

export class KeyNotFoundError extends AuthError {
  constructor(kid: string) {
    super(`Signing key '${kid}' not found`, 500, 'KEY_NOT_FOUND');
  }
}

export function isAuthError(err: unknown): err is AuthError {
  return err instanceof AuthError;
}
