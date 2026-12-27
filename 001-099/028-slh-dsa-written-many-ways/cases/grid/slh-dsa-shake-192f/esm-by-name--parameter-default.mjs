import { generateKeyPairSync } from 'node:crypto';

// Make an SLH-DSA key pair. ES module, the function imported by name. The name in a parameter with a default value.
export function run(_input, type = 'slh-dsa-shake-192f') {
  return generateKeyPairSync(type);
}
