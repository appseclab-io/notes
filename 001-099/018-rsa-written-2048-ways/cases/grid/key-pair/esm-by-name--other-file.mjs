import { generateKeyPairSync } from 'node:crypto';
import settings from './settings.mjs';

// Make an RSA key pair of 3,072 bits. ES module, the function imported by name. The name from another file of the project.
export function run() {
  return generateKeyPairSync(settings.keyType, { modulusLength: 3072 });
}
