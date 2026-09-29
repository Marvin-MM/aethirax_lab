/**
 * Result<T, E> — functional error handling without throwing in domain/application layers.
 * Use Ok() for success and Err() for failure.
 */

export type Result<T, E extends Error = Error> = Ok<T> | Err<E>;

export interface Ok<T> {
  readonly success: true;
  readonly data: T;
}

export interface Err<E extends Error = Error> {
  readonly success: false;
  readonly error: E;
}

export function ok<T>(data: T): Ok<T> {
  return { success: true, data };
}

export function err<E extends Error = Error>(error: E): Err<E> {
  return { success: false, error };
}

export function isOk<T>(result: Result<T>): result is Ok<T> {
  return result.success === true;
}

export function isErr<E extends Error = Error>(result: Result<unknown, E>): result is Err<E> {
  return result.success === false;
}
