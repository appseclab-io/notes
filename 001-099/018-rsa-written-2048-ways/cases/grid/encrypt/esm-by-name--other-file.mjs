import { publicEncrypt } from 'node:crypto';
import settings from './settings.mjs';

// Encrypt with RSA: OAEP and SHA-256. ES module, the function imported by name. The name from another file of the project.
export function run({ publicKey, secret }) {
  return publicEncrypt({ key: publicKey, oaepHash: settings.oaepHash }, secret);
}
