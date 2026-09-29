/**
 * gRPC smoke check: calls the legacy auth.AuthService/HealthCheck.
 *
 *   GRPC_TARGET=localhost:50051 bun run scripts/grpc-smoke.ts
 *
 * Uses SERVICE_SECRET from the environment (Bun loads .env). Plaintext only;
 * for mTLS targets use a real client with certificates.
 */
import * as grpc from '@grpc/grpc-js';
import * as protoLoader from '@grpc/proto-loader';
import { LEGACY_AUTH_PROTO, PROTO_ROOT } from '@aethirax/proto';

const target = process.env['GRPC_TARGET'] ?? `localhost:${process.env['GRPC_PORT'] ?? '50051'}`;
const secret = process.env['SERVICE_SECRET'] ?? '';

const definition = protoLoader.loadSync(LEGACY_AUTH_PROTO, { keepCase: true, defaults: true, includeDirs: [PROTO_ROOT] });
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const pkg = grpc.loadPackageDefinition(definition) as any;
const client = new pkg.auth.AuthService(target, grpc.credentials.createInsecure());

const metadata = new grpc.Metadata();
metadata.set('x-service-secret', secret);

client.HealthCheck({}, metadata, { deadline: Date.now() + 5000 }, (err: grpc.ServiceError | null, res: unknown) => {
  if (err) {
    console.error(`[grpc-smoke] ${grpc.status[err.code]}: ${err.details}`);
    process.exit(1);
  }
  console.log('[grpc-smoke] HealthCheck:', JSON.stringify(res));
  process.exit(0);
});
