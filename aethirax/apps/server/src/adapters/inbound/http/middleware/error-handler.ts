/**
 * Error handler and API response envelope.
 */
import Elysia from 'elysia';
import { AuthError, ValidationError } from '../../../../shared/errors/index.js';
import type { ApiResponse } from '../../../../shared/types/index.js';
import { logger } from '../../../../infrastructure/logger.js';

export function errorResponse(code: string, message: string, details?: unknown): ApiResponse {
  return {
    success: false,
    error: { code, message, details },
  };
}

export function successResponse<T>(data: T): ApiResponse<T> {
  return { success: true, data };
}

export function createErrorHandlerPlugin() {
  return new Elysia({ name: 'error-handler' }).onError({ as: 'global' }, ({ error, set, request }) => {
    const requestId = request.headers.get('x-request-id') ?? 'unknown';

    const isAuthError =
      error instanceof AuthError ||
      (error instanceof Error && 'statusCode' in error && 'code' in error);

    if (isAuthError) {
      const authErr = error as AuthError;
      if (authErr.isOperational) {
        logger.warn(
          { code: authErr.code, statusCode: authErr.statusCode, requestId },
          `[HTTP] Auth error: ${authErr.message}`,
        );
      } else {
        logger.error(
          { err: authErr, requestId },
          '[HTTP] Non-operational auth error',
        );
      }

      set.status = authErr.statusCode;
      const response: ApiResponse = {
        success: false,
        error: { code: authErr.code, message: authErr.message },
      };

      if (authErr instanceof ValidationError && authErr.details) {
        response.error!.details = authErr.details;
      }

      return response;
    }

    // Zod / Elysia validation errors
    const errAny = error as Record<string, unknown>;
    if (errAny['type'] === 'validation' || errAny['name'] === 'ZodError') {
      set.status = 400;
      return errorResponse('VALIDATION_ERROR', 'Request validation failed', String(errAny['message'] ?? ''));
    }

    // Unknown errors
    logger.error({ err: error, requestId }, '[HTTP] Unhandled error');
    set.status = 500;
    return errorResponse('INTERNAL_ERROR', 'An unexpected error occurred. Please try again.');
  });
}

/**
 * Request ID middleware — generates a UUID for every request.
 */
export function createRequestIdPlugin() {
  return new Elysia({ name: 'request-id' })
    .derive({ as: 'global' }, ({ request }) => {
      const incomingId = request.headers.get('x-request-id');
      const requestId = incomingId ?? crypto.randomUUID();
      return { requestId };
    })
    .onAfterHandle({ as: 'global' }, ({ set, requestId }) => {
      (set.headers as Record<string, string>)['X-Request-ID'] = requestId;
    });
}
