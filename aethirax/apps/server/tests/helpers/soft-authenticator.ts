/**
 * A software WebAuthn authenticator for tests (ES256, attestation "none").
 * Produces registration and assertion responses exactly as a browser would
 * hand them to the server, so the real `@simplewebauthn/server` verification
 * runs unmodified. Origin, RP ID, flags and counters are controllable to
 * exercise the negative paths.
 */
import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto';
import { isoCBOR } from '@simplewebauthn/server/helpers';

const FLAG_UP = 0x01;
const FLAG_UV = 0x04;
const FLAG_BE = 0x08;
const FLAG_BS = 0x10;
const FLAG_AT = 0x40;

const b64url = (bytes: Uint8Array | Buffer): string => Buffer.from(bytes).toString('base64url');
const sha256 = (data: Uint8Array | Buffer | string): Buffer => createHash('sha256').update(data).digest();

export interface CeremonyOptions {
  origin: string;
  rpId: string;
  userVerified?: boolean;
  /** Override the clientData type (e.g. to replay a get as a create). */
  type?: string;
}

export class SoftAuthenticator {
  readonly credentialId: Buffer = randomBytes(32);
  private readonly privateKey: KeyObject;
  private readonly publicJwk: { x: string; y: string };
  counter = 0;
  userHandle: string | null = null;

  constructor(private readonly options: { synced?: boolean } = {}) {
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    this.privateKey = privateKey;
    const jwk = publicKey.export({ format: 'jwk' }) as { x: string; y: string };
    this.publicJwk = { x: jwk.x, y: jwk.y };
  }

  get id(): string {
    return b64url(this.credentialId);
  }

  private flags(userVerified: boolean, extra = 0): number {
    let flags = FLAG_UP | extra;
    if (userVerified) flags |= FLAG_UV;
    if (this.options.synced) flags |= FLAG_BE | FLAG_BS;
    return flags;
  }

  private cosePublicKey(): Uint8Array {
    const map = new Map<number, number | Uint8Array>([
      [1, 2], // kty: EC2
      [3, -7], // alg: ES256
      [-1, 1], // crv: P-256
      [-2, Buffer.from(this.publicJwk.x, 'base64url')],
      [-3, Buffer.from(this.publicJwk.y, 'base64url')],
    ]);
    return isoCBOR.encode(map);
  }

  /** navigator.credentials.create() */
  register(options: { challenge: string; user: { id: string } }, ceremony: CeremonyOptions): Record<string, unknown> {
    this.userHandle = options.user.id;
    const clientData = Buffer.from(JSON.stringify({ type: ceremony.type ?? 'webauthn.create', challenge: options.challenge, origin: ceremony.origin, crossOrigin: false }));
    const credIdLength = Buffer.alloc(2);
    credIdLength.writeUInt16BE(this.credentialId.length);
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(this.counter);
    const authData = Buffer.concat([
      sha256(ceremony.rpId),
      Buffer.from([this.flags(ceremony.userVerified ?? true, FLAG_AT)]),
      counter,
      Buffer.alloc(16), // AAGUID (none)
      credIdLength,
      this.credentialId,
      Buffer.from(this.cosePublicKey()),
    ]);
    const attestationObject = isoCBOR.encode(new Map<string, unknown>([['fmt', 'none'], ['attStmt', new Map()], ['authData', new Uint8Array(authData)]]) as never);
    return {
      id: this.id,
      rawId: this.id,
      type: 'public-key',
      response: {
        clientDataJSON: b64url(clientData),
        attestationObject: b64url(attestationObject),
        transports: ['internal', 'hybrid'],
      },
      clientExtensionResults: {},
      authenticatorAttachment: 'platform',
    };
  }

  /** navigator.credentials.get() — `counterStep` 0 behaves like a synced passkey. */
  assert(options: { challenge: string }, ceremony: CeremonyOptions & { counter?: number }): Record<string, unknown> {
    if (ceremony.counter !== undefined) this.counter = ceremony.counter;
    const clientData = Buffer.from(JSON.stringify({ type: ceremony.type ?? 'webauthn.get', challenge: options.challenge, origin: ceremony.origin, crossOrigin: false }));
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(this.counter);
    const authData = Buffer.concat([sha256(ceremony.rpId), Buffer.from([this.flags(ceremony.userVerified ?? true)]), counter]);
    const signature = sign('sha256', Buffer.concat([authData, sha256(clientData)]), this.privateKey); // DER, as WebAuthn requires
    return {
      id: this.id,
      rawId: this.id,
      type: 'public-key',
      response: {
        clientDataJSON: b64url(clientData),
        authenticatorData: b64url(authData),
        signature: b64url(signature),
        ...(this.userHandle && { userHandle: this.userHandle }),
      },
      clientExtensionResults: {},
      authenticatorAttachment: 'platform',
    };
  }
}
