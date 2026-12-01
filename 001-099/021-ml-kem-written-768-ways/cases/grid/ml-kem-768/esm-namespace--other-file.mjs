import * as crypto from 'node:crypto';
import settings from './settings.mjs';

// Make an ML-KEM key pair. ES module, namespace import. The name from another module of the project.
export function run() {
  return crypto.generateKeyPairSync(settings.kem);
}
