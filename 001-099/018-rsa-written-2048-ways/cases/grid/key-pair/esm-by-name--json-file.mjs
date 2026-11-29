import { generateKeyPairSync } from 'node:crypto';
import settings from './settings.json' with { type: 'json' };

// Make an RSA key pair of 3,072 bits. ES module, the function imported by name. The name from a JSON file of the project.
export function run() {
  return generateKeyPairSync(settings.keyType, { modulusLength: 3072 });
}
