import { publicEncrypt } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. TypeScript, the function imported by name, with types. The name in a constant inside the function.
export function run({ publicKey, secret }: { publicKey: KeyObject; secret: Buffer }) {
  const hash = 'sha256';
  return publicEncrypt({ key: publicKey, oaepHash: hash }, secret);
}
