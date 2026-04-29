# auth-at-scale-node

Production-grade Auth & Authorization system in Node.js + TypeScript,
structured exactly as big tech companies deploy it.

## Architecture

```
┌──────────────────────────────────────────────────────────────────────────┐
│                              CLIENT                                      │
└──────────────────────┬───────────────────────────────────────────────────┘
                       │ HTTPS
                       ▼
┌──────────────────────────────────────────────────────────────────────────┐
│                         API GATEWAY  :4000                               │
│  ┌─────────────┐  ┌──────────────┐  ┌────────────┐  ┌────────────────┐  │
│  │ Rate Limiter│→ │ JWT Validator│→ │  Blocklist │→ │  RBAC + ABAC  │  │
│  │ (Redis SWR) │  │ (<1ms local) │  │  (Redis)   │  │    Engine      │  │
│  └─────────────┘  └──────┬───────┘  └────────────┘  └───────┬────────┘  │
│                          │ cache miss                         │           │
│              ┌───────────▼──────────────┐                    │           │
│              │    PublicKeyCache        │                    │           │
│              │  JWKS TTL: 5min         │                    │           │
│              └───────────┬──────────────┘                    │           │
└──────────────────────────│────────────────────────────────────│───────────┘
                           │ /.well-known/jwks.json (on miss)   │
          ┌────────────────▼──────────────────────┐            │
          │         IDENTITY PROVIDER  :3000       │            │
          │  ┌──────────┐  ┌──────────────────┐   │            │
          │  │ KeyManager│  │  Token Issuer    │   │            │
          │  │ RSA-2048  │  │  RS256 15min AT  │   │            │
          │  │ kid rotation│  │  7d RT rotation  │   │            │
          │  └──────────┘  └──────────────────┘   │            │
          │                         │               │            │
          │  POST /auth/login       │               │            │
          │  POST /auth/refresh     ▼               │            │
          │  POST /auth/logout   ┌─────┐            │            │
          │  POST /auth/introspect│Redis│            │            │
          │  GET  /.well-known/  │Store│            │            │
          │       jwks.json      └─────┘            │            │
          └─────────────────────────────────────────┘            │
                                                                  │
          ┌───────────────────────────────────────────────────────▼──────┐
          │                  MICROSERVICES                                 │
          │                                                                │
          │  ┌──────────────────────┐    ┌──────────────────────────┐     │
          │  │   Service A  :5001   │    │    Service B  :5002       │     │
          │  │  - JWT validated     │    │  - JWT validated           │     │
          │  │  - RBAC enforced     │    │  - RBAC + ABAC enforced   │     │
          │  │  - X-User-* headers  │    │  - Dept-aware policies     │     │
          │  └──────────────────────┘    └──────────────────────────┘     │
          └────────────────────────────────────────────────────────────────┘

          ┌────────────────────────────────────────────────────────────────┐
          │                 REDIS (Session State)                          │
          │  refresh:token:{token}     — one-time-use refresh tokens       │
          │  refresh:family:{family}   — token family (reuse detection)    │
          │  blocklist:jti:{jti}       — revoked access token JTIs         │
          │  rl:global:{ip}            — sliding window rate limit scores  │
          │  rl:user:{userId}          — per-user rate limit scores        │
          └────────────────────────────────────────────────────────────────┘
```

## Stack

| Layer | Technology |
|-------|-----------|
| Runtime | Node.js 20+ / TypeScript 5 |
| HTTP | Express 4 |
| JWT | `jose` (Web Crypto, RS256) |
| Cache / Session | `ioredis` → Redis 7 |
| Validation | `zod` |
| Logging | `winston` (structured JSON) |
| Tests | Vitest |
| Infra | Docker Compose (Redis primary + 2 replicas + Sentinel) |

## Quick start

```bash
# 1. Install deps
npm install

# 2. Copy env
cp .env.example .env

# 3. Start Redis
docker compose up -d redis-primary

# 4. Start all services (4 terminals)
npm run dev:idp        # :3000
npm run dev:gateway    # :4000
npm run dev:service-a  # :5001
npm run dev:service-b  # :5002
```

## Design Decisions

### Why RS256 over HS256?

HS256 uses a **shared secret**: every service that validates tokens must possess
the secret. At scale this means:

- The secret must be distributed to dozens of services → large blast radius if leaked
- Secret rotation requires redeployment of every consumer
- No way to distinguish who signed the token

RS256 uses **asymmetric keys**: the IdP holds the private key (never shared),
and public keys are distributed via JWKS. Any service can verify tokens
**without having signing capability**. Leaked public keys are harmless.

### Why 15-minute access tokens?

Short-lived tokens limit the blast radius of a stolen token to the remaining
lifetime. Even with no network call on validation (zero IdP dependency),
tokens self-expire.

Combined with the Redis blocklist (for explicit revocation), you get
**both timeliness and immediate revocation** without sacrificing performance.

### Why Redis blocklist instead of stateful sessions?

Stateful sessions (storing session data server-side) don't scale horizontally
without sticky sessions or centralized storage. With JWT + a blocklist:

- Validation is a local crypto op (<1ms) — no network call
- Revocation (logout, ban) adds the `jti` to Redis with TTL = remaining lifetime
- Redis entries auto-expire — no cleanup job needed
- The blocklist is O(1) `EXISTS` per request — ~0.3ms at Redis P99

### Why refresh token rotation?

Each refresh token is **single-use**. On use:
1. Old token is atomically deleted from Redis
2. New token is issued and stored in the same *family*

If an attacker steals a refresh token and uses it, the legitimate user's
next refresh will find the token gone and trigger a family revocation,
invalidating the attacker's session. This implements **detect-and-revoke**
for stolen tokens (RFC 6749 §10.4).

### Why sliding window rate limiter?

Fixed-window limiters allow 2× burst at window boundaries (send 100 at
11:59:59, another 100 at 12:00:00). A **sliding window** using Redis sorted
sets (score = timestamp, remove scores older than window) accurately
enforces the limit at any point in time.

### Why JWKS caching with auto-refresh on unknown kid?

Fetching the JWKS on every request would add IdP latency to every API call.
The gateway caches public keys in memory (5-minute TTL).

Key rotation is seamless: when a token arrives with an unknown `kid`, the
gateway triggers a **one-time re-fetch**. If the new key is found, it
validates the token. If not, it rejects. This supports zero-downtime rotation.

### Why RBAC + ABAC, not one or the other?

**RBAC** (Role-Based Access Control) is fast (O(1) map lookup) and covers
coarse-grained permissions: "editors can write, viewers can only read".

**ABAC** (Attribute-Based Access Control) adds fine-grained contextual
policies that roles alone can't express: "engineering users can write to
engineering resources, but only during business hours, and only if their
clearance level ≥ resource sensitivity".

Combining them gives the best of both worlds. RBAC is evaluated first as a
cheap fast-path; ABAC only runs when RBAC passes.

## Auth Flows

### Login

```bash
curl -X POST http://localhost:3000/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email": "alice@example.com", "password": "password123"}'
```

Response:
```json
{
  "access_token": "eyJ...",
  "refresh_token": "a1b2c3...",
  "id_token": "eyJ...",
  "token_type": "Bearer",
  "expires_in": 900,
  "scope": "openid profile email"
}
```

### Access a protected resource

```bash
export AT="<access_token from login>"

curl http://localhost:4000/api/service-a/data \
  -H "Authorization: Bearer $AT"
```

### Refresh the access token (rotation)

```bash
curl -X POST http://localhost:3000/auth/refresh \
  -H 'Content-Type: application/json' \
  -d '{"refreshToken": "<refresh_token>"}'
```

The old refresh token is **immediately invalidated**. The response contains
a new access token and a new refresh token.

### Logout (revoke all tokens)

```bash
curl -X POST http://localhost:3000/auth/logout \
  -H "Authorization: Bearer $AT" \
  -H 'Content-Type: application/json' \
  -d '{"refreshToken": "<refresh_token>"}'
```

The JWT's `jti` is added to the Redis blocklist. The refresh token is revoked.
Any subsequent use of the access token will be rejected with `TOKEN_REVOKED`.

### Introspect a token (RFC 7662)

```bash
curl -X POST http://localhost:3000/auth/introspect \
  -H 'Content-Type: application/json' \
  -d '{"token": "<access_token>"}'
```

### JWKS endpoint

```bash
curl http://localhost:3000/.well-known/jwks.json
```

### Trigger key rotation (admin)

```bash
curl -X POST http://localhost:3000/auth/rotate-keys
```

After rotation, the gateway auto-refreshes its key cache on the next request
with the new `kid`. Old tokens signed with the previous key continue to work
until they expire (old key is retained in JWKS).

## RBAC Examples

| User | Role | Can read data? | Can write? | Can delete? | Can admin? |
|------|------|----------------|------------|-------------|------------|
| Alice | admin | ✅ | ✅ | ✅ | ✅ |
| Bob | editor | ✅ | ✅ | ❌ | ❌ |
| Carol | viewer | ✅ | ❌ | ❌ | ❌ |

```bash
# Login as Carol (viewer) — can read
curl -X POST http://localhost:3000/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"carol@example.com","password":"password123"}'

export CAROL_AT="<carol access token>"

# Read: OK (viewer+)
curl http://localhost:4000/api/service-a/data \
  -H "Authorization: Bearer $CAROL_AT"

# Write: 403 Forbidden
curl -X POST http://localhost:4000/api/service-a/resource \
  -H "Authorization: Bearer $CAROL_AT" \
  -H 'Content-Type: application/json' \
  -d '{"name":"test"}'
```

## ABAC Examples

```bash
# Alice (engineering, clearance=5) → can access TOP_SECRET reports
curl http://localhost:4000/api/service-b/reports/sensitive \
  -H "Authorization: Bearer $ALICE_AT"
# → 200 OK

# Bob (marketing, clearance=3) → clearance too low for sensitivity=5
curl http://localhost:4000/api/service-b/reports/sensitive \
  -H "Authorization: Bearer $BOB_AT"
# → 403 Forbidden: "User clearance 3 below required minimum 4"
```

## Tests

```bash
npm test                    # run all unit tests
npm run test:coverage       # with coverage report
npm run test:watch          # watch mode
```

Test coverage includes:
- Token signing, verification, expiry, tamper rejection
- RBAC role expansion and permission map
- ABAC clearance, department, maintenance window, and admin panel policies
- Redis blocklist add/check/remove
- Key rotation isolation (old tokens still verify with old key)
- JWKS export format validation

## Project Structure

```
src/
├── shared/
│   ├── config.ts       — Zod-validated env vars
│   ├── types.ts        — Shared TypeScript interfaces
│   ├── jwt.ts          — sign/verify/decode utilities (jose)
│   ├── errors.ts       — Typed auth error classes
│   └── logger.ts       — Winston structured logger
│
├── idp/
│   ├── keys/
│   │   ├── key-manager.ts    — RSA key pair generation, rotation, JWKS
│   │   └── jwks.ts           — /.well-known/jwks.json route
│   ├── flows/
│   │   ├── token-issuer.ts   — issueTokenSet (AT + RT + ID token)
│   │   └── oidc.ts           — user authentication, mock user store
│   ├── routes/
│   │   └── auth.ts           — /auth/login, refresh, logout, introspect
│   └── server.ts
│
├── gateway/
│   ├── middleware/
│   │   ├── jwt-validator.ts  — local JWT validation, <1ms
│   │   ├── rate-limiter.ts   — sliding window via Redis
│   │   └── blocklist.ts      — revocation check
│   ├── public-key-cache.ts   — JWKS cache with auto-refresh on unknown kid
│   └── server.ts
│
├── authz/
│   ├── rbac/
│   │   ├── roles.ts          — role hierarchy + expansion
│   │   ├── permissions.ts    — resource:action → required role map
│   │   └── middleware.ts     — Express RBAC middleware
│   ├── abac/
│   │   ├── policy.ts         — policy DSL definitions
│   │   └── evaluator.ts      — attribute resolver + policy evaluator
│   └── engine.ts             — can(user, action, resource) API
│
├── session/
│   ├── redis-store.ts        — ioredis client singleton
│   ├── token-blocklist.ts    — jti blocklist (add/isBlocked/remove)
│   └── refresh-rotation.ts   — one-time-use RT rotation + family reuse detection
│
└── services/
    ├── service-a/server.ts   — dummy microservice, JWT validated
    └── service-b/server.ts   — dummy microservice, RBAC + ABAC
```
