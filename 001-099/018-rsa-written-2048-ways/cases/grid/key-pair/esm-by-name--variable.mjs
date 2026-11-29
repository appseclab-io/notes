import { generateKeyPairSync } from 'node:crypto';

// Make an RSA key pair of 3,072 bits. ES module, the function imported by name. The name in a variable set on another line.
export function run() {
  let type;
  type = 'rsa';
  return generateKeyPairSync(type, { modulusLength: 3072 });
}
