import type { IKeyEncryption } from '../../ports/oidc.ports.js';
import { decryptWithKeyRing, encryptWithKeyRing } from '../../../../shared/crypto/encryption.js';
import type { KeyLike } from '../../../../shared/crypto/key-ring.js';

/**
 * AES-256-GCM key encryption with a local, rotatable key ring. Swap for a
 * KMS/HSM-backed IKeyEncryption in production without code changes above.
 */
export class LocalKeyEncryption implements IKeyEncryption {
  constructor(private readonly ring: KeyLike, private readonly currentKid: string) {}

  async encrypt(plaintext: string): Promise<{ kekKid: string; ciphertext: string }> {
    return { kekKid: this.currentKid, ciphertext: await encryptWithKeyRing(plaintext, this.ring) };
  }

  decrypt(ciphertext: string): Promise<string> {
    return decryptWithKeyRing(ciphertext, this.ring);
  }
}
