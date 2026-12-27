import { generateKeyPairSync } from 'node:crypto';

// Make an SLH-DSA key pair. TypeScript, the function imported by name. The name in a template literal, with the level as a number.
export function run() {
  const level = 256;
  return generateKeyPairSync(`slh-dsa-shake-${level}f`);
}
