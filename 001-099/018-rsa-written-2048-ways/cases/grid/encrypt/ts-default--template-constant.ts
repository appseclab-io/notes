import crypto from 'node:crypto';
import type { KeyObject } from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. TypeScript, default import, with types. The name in a template literal with a constant inside.
export function run({ publicKey, secret }: { publicKey: KeyObject; secret: Buffer }) {
  const bits = 256;
  return crypto.publicEncrypt({ key: publicKey, oaepHash: `sha${bits}` }, secret);
}
