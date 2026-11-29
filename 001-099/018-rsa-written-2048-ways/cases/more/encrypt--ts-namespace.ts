import * as crypto from 'node:crypto';
import type { KeyObject } from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. TypeScript, namespace import, with types. The control: written in the call.
export function run({ publicKey, secret }: { publicKey: KeyObject; secret: Buffer }) {
  return crypto.publicEncrypt({ key: publicKey, oaepHash: 'sha256' }, secret);
}
