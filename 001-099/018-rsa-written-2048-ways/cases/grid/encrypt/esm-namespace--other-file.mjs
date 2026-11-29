import * as crypto from 'node:crypto';
import settings from './settings.mjs';

// Encrypt with RSA: OAEP and SHA-256. ES module, namespace import. The name from another file of the project.
export function run({ publicKey, secret }) {
  return crypto.publicEncrypt({ key: publicKey, oaepHash: settings.oaepHash }, secret);
}
