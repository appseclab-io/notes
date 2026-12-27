import { generateKeyPairSync } from 'node:crypto';

// Make an SLH-DSA key pair. ES module, the function imported by name. The name in a template literal, with the level as a number.
export function run() {
  const level = 192;
  return generateKeyPairSync(`slh-dsa-shake-${level}s`);
}
