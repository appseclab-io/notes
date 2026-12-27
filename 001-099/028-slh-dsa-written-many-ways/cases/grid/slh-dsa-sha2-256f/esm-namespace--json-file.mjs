import * as crypto from 'node:crypto';
import settings from './settings.json' with { type: 'json' };

// Make an SLH-DSA key pair. ES module, namespace import. The name from a JSON file of the project.
export function run() {
  return crypto.generateKeyPairSync(settings.signature);
}
