import { generateKeyPairSync } from 'node:crypto';
import settings from './settings.json' with { type: 'json' };

// Make an ML-KEM key pair. TypeScript, the function imported by name. The name from a JSON file of the project.
export function run() {
  return generateKeyPairSync(settings.kem);
}
