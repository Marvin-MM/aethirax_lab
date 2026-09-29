import { Elysia } from 'elysia';
import { AuthError, OtpError } from './src/shared/errors/index.js';
import { logger } from './src/infrastructure/logger.js';
import { createErrorHandlerPlugin } from './src/adapters/inbound/http/middleware/error-handler.js';

const app = new Elysia()
  .use(createErrorHandlerPlugin())
  .get('/', () => {
    throw new OtpError('Invalid verification code.', 'OTP_INVALID');
  })
  .listen(3000);

const res = await fetch('http://localhost:3000/');
console.log("Status:", res.status);
console.log("Response:", await res.text());
process.exit(0);
