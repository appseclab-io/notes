import { publicEncrypt } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. TypeScript, the function imported by name, with types. The name in a property of an object of the file.
const settings = { oaepHash: 'sha256' };

export function run({ publicKey, secret }: { publicKey: KeyObject; secret: Buffer }) {
  return publicEncrypt({ key: publicKey, oaepHash: settings.oaepHash }, secret);
}
