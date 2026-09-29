/**
 * Pino structured logger with:
 * - Sensitive field redaction (password, token, otp, session_id, authorization)
 * - pino-pretty in development, JSON in production
 * - Correct log levels per environment
 */
import pino from 'pino';
import { isDevelopment } from './config/env.js';

// Fields that must never appear in logs
const REDACTED_PATHS = [
  'password',
  'password_hash',
  'passwordHash',
  'current_password',
  'new_password',
  'token',
  'access_token',
  'refresh_token',
  'otp',
  'otp_hash',
  'otpHash',
  'session_id',
  'sessionId',
  'cookie',
  'authorization',
  'Authorization',
  'x-service-secret',
  'serviceSecret',
  '*.password',
  '*.token',
  '*.otp',
  '*.session_id',
  'req.headers.cookie',
  'req.headers.authorization',
];

const transport = isDevelopment
  ? {
      target: 'pino-pretty',
      options: {
        colorize: true,
        translateTime: 'SYS:standard',
        ignore: 'pid,hostname',
      },
    }
  : undefined;

export const logger = pino(
  {
    level: isDevelopment ? 'debug' : 'info',
    redact: {
      paths: REDACTED_PATHS,
      censor: '[REDACTED]',
    },
    serializers: {
      err: pino.stdSerializers.err,
      error: pino.stdSerializers.err,
    },
    base: {
      service: 'aethirax-server',
      version: '1.0.0',
    },
  },
  transport ? pino.transport(transport) : undefined,
);

export type Logger = typeof logger;
