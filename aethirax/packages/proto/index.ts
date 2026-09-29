/**
 * Absolute paths to the Aethirax .proto contracts.
 *
 * Consumers load protos through these constants instead of resolving paths
 * relative to `process.cwd()`, so loading works the same from the workspace,
 * from tests, and from the container image.
 */
import path from 'node:path';
import { fileURLToPath } from 'node:url';

/** Directory that contains every .proto file (the proto-loader include root). */
export const PROTO_ROOT: string = path.dirname(fileURLToPath(import.meta.url));

/**
 * Legacy service contract: package `auth`, service `AuthService`.
 * DEPRECATED — kept wire-compatible for existing callers (decision D12).
 */
export const LEGACY_AUTH_PROTO: string = path.join(PROTO_ROOT, 'auth.proto');

/** Directory holding the versioned `aethirax.identity.v1` contracts. */
export const IDENTITY_V1_PROTO_DIR: string = path.join(PROTO_ROOT, 'aethirax', 'identity', 'v1');
