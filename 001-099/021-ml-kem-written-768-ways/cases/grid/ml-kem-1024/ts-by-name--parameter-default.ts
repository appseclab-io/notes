import { generateKeyPairSync } from 'node:crypto';

// Make an ML-KEM key pair. TypeScript, the function imported by name. The name in a parameter with a default value.
export function run(_input: unknown, type = 'ml-kem-1024') {
  return generateKeyPairSync(type);
}
