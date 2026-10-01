/**
 * Pino structured logger with:
 * - Deep, case-insensitive redaction of every secret-bearing field name
 *   (observability/redaction.ts) applied to each log record, plus fixed
 *   header paths via pino's own `redact`
 * - pino-pretty in development, JSON otherwise
 * - Optional capture to a file (LOG_CAPTURE_FILE) used by the test-run
 *   secret scan (scripts/scan-logs.ts)
 */
import pino from 'pino';
import { isDevelopment } from './config/env.js';
import { redactDeep, REDACTED } from './observability/redaction.js';

// Header paths (hyphenated names need bracket notation for fast-redact).
const REDACTED_PATHS = [
  'req.headers.cookie',
  'req.headers.authorization',
  'req.headers["x-service-secret"]',
  'req.headers["x-csrf-token"]',
  'req.headers["x-internal-secret"]',
  'res.headers["set-cookie"]',
];

const captureFile = process.env['LOG_CAPTURE_FILE'];

const transport = isDevelopment && !captureFile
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
    level: process.env['LOG_LEVEL'] ?? (isDevelopment ? 'debug' : 'info'),
    redact: {
      paths: REDACTED_PATHS,
      censor: REDACTED,
    },
    formatters: {
      log: (record) => redactDeep(record) as Record<string, unknown>,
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
  captureFile
    ? pino.destination({ dest: captureFile, append: true, sync: true })
    : transport ? pino.transport(transport) : undefined,
);

export type Logger = typeof logger;
