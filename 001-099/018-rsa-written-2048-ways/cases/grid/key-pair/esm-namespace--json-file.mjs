import * as crypto from 'node:crypto';
import settings from './settings.json' with { type: 'json' };

// Make an RSA key pair of 3,072 bits. ES module, namespace import. The name from a JSON file of the project.
export function run() {
  return crypto.generateKeyPairSync(settings.keyType, { modulusLength: 3072 });
}
