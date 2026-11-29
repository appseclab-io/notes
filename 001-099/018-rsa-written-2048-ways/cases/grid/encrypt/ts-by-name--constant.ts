import { publicEncrypt } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. TypeScript, the function imported by name, with types. The name in a constant of the file.
const OAEP_HASH = 'sha256';

export function run({ publicKey, secret }: { publicKey: KeyObject; secret: Buffer }) {
  return publicEncrypt({ key: publicKey, oaepHash: OAEP_HASH }, secret);
}
