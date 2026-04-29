import winston from 'winston';
import { config } from './config.js';

const { combine, timestamp, json, colorize, printf, errors } = winston.format;

const devFormat = combine(
  colorize({ all: true }),
  timestamp({ format: 'HH:mm:ss.SSS' }),
  errors({ stack: true }),
  printf(({ level, message, timestamp, service, ...meta }) => {
    const metaStr = Object.keys(meta).length ? ` ${JSON.stringify(meta)}` : '';
    return `${timestamp} [${service ?? 'app'}] ${level}: ${message}${metaStr}`;
  }),
);

const prodFormat = combine(
  timestamp(),
  errors({ stack: true }),
  json(),
);

export function createLogger(service: string) {
  return winston.createLogger({
    level: config.LOG_LEVEL,
    defaultMeta: { service },
    format: config.NODE_ENV === 'production' ? prodFormat : devFormat,
    transports: [
      new winston.transports.Console(),
    ],
  });
}

export const logger = createLogger('auth-at-scale');
