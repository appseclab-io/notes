import { publicEncrypt } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. TypeScript, the function imported by name, with types. The options spread from defaults.
const BASE = { oaepHash: 'sha256' };

export function run({ publicKey, secret }: { publicKey: KeyObject; secret: Buffer }) {
  return publicEncrypt({ ...BASE, key: publicKey }, secret);
}
