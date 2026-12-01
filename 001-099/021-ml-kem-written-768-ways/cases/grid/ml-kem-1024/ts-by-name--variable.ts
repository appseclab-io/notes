import { generateKeyPairSync } from 'node:crypto';

// Make an ML-KEM key pair. TypeScript, the function imported by name. The name in a variable set on another line.
export function run() {
  let type;
  type = 'ml-kem-1024';
  return generateKeyPairSync(type);
}
