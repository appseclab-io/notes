import { generateKeyPairSync } from 'node:crypto';

// Make an SLH-DSA key pair. TypeScript, the function imported by name. The name in a parameter with a default value.
export function run(_input: unknown, type = 'slh-dsa-shake-128f') {
  return generateKeyPairSync(type);
}
