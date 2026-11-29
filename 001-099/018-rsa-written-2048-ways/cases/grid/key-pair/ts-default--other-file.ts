import crypto from 'node:crypto';
import settings from './settings.mjs';

// Make an RSA key pair of 3,072 bits. TypeScript, default import, with types. The name from another file of the project.
export function run() {
  return crypto.generateKeyPairSync(settings.keyType, { modulusLength: 3072 });
}
