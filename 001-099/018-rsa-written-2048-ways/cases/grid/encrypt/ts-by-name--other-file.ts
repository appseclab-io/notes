import { publicEncrypt } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import settings from './settings.mjs';

// Encrypt with RSA: OAEP and SHA-256. TypeScript, the function imported by name, with types. The name from another file of the project.
export function run({ publicKey, secret }: { publicKey: KeyObject; secret: Buffer }) {
  return publicEncrypt({ key: publicKey, oaepHash: settings.oaepHash }, secret);
}
