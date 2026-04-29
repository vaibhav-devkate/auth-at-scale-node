import 'dotenv/config';
import { z } from 'zod';

const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'production', 'test']).default('development'),

  IDP_PORT: z.coerce.number().default(3000),
  IDP_ISSUER: z.string().url().default('http://localhost:3000'),

  GATEWAY_PORT: z.coerce.number().default(4000),
  GATEWAY_JWKS_URL: z.string().url().default('http://localhost:3000/.well-known/jwks.json'),

  SERVICE_A_PORT: z.coerce.number().default(5001),
  SERVICE_B_PORT: z.coerce.number().default(5002),

  REDIS_URL: z.string().default('redis://localhost:6379'),

  ACCESS_TOKEN_TTL: z.coerce.number().default(900),
  REFRESH_TOKEN_TTL: z.coerce.number().default(604800),
  ID_TOKEN_TTL: z.coerce.number().default(3600),

  RATE_LIMIT_WINDOW_MS: z.coerce.number().default(60_000),
  RATE_LIMIT_MAX_REQUESTS: z.coerce.number().default(100),
  AUTH_RATE_LIMIT_MAX: z.coerce.number().default(10),

  KEY_ROTATION_INTERVAL_MS: z.coerce.number().default(86_400_000),
  KEY_RETENTION_COUNT: z.coerce.number().default(3),

  JWKS_CACHE_TTL_MS: z.coerce.number().default(300_000),
  JWKS_REFRESH_INTERVAL_MS: z.coerce.number().default(600_000),

  LOG_LEVEL: z.enum(['error', 'warn', 'info', 'debug']).default('info'),
});

const parsed = envSchema.safeParse(process.env);

if (!parsed.success) {
  console.error('Invalid environment variables:', parsed.error.flatten().fieldErrors);
  process.exit(1);
}

export const config = parsed.data;
export type Config = typeof config;
