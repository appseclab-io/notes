import { generateKeyPairSync } from 'node:crypto';
import settings from './settings.mjs';

// Make an SLH-DSA key pair. TypeScript, the function imported by name. The name from another module of the project.
export function run() {
  return generateKeyPairSync(settings.signature);
}
