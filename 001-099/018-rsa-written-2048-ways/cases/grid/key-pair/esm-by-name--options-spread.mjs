import { generateKeyPairSync } from 'node:crypto';

// Make an RSA key pair of 3,072 bits. ES module, the function imported by name. The options spread from defaults.
const BASE = { modulusLength: 3072 };

export function run() {
  return generateKeyPairSync('rsa', { ...BASE });
}
