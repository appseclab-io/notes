import * as crypto from 'node:crypto';

// Make an SLH-DSA key pair. ES module, namespace import. The name in a template literal, with the level as a number.
export function run() {
  const level = 128;
  return crypto.generateKeyPairSync(`slh-dsa-shake-${level}f`);
}
