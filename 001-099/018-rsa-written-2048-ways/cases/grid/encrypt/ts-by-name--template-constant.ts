import { publicEncrypt } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. TypeScript, the function imported by name, with types. The name in a template literal with a constant inside.
export function run({ publicKey, secret }: { publicKey: KeyObject; secret: Buffer }) {
  const bits = 256;
  return publicEncrypt({ key: publicKey, oaepHash: `sha${bits}` }, secret);
}
