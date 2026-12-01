import { generateKeyPairSync } from 'node:crypto';

// Make an ML-KEM key pair. TypeScript, the function imported by name. The name in a template literal, with the level as a number.
export function run() {
  const level = 1024;
  return generateKeyPairSync(`ml-kem-${level}`);
}
