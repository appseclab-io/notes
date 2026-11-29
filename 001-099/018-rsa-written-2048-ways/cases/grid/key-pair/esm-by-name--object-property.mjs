import { generateKeyPairSync } from 'node:crypto';

// Make an RSA key pair of 3,072 bits. ES module, the function imported by name. The name in a property of an object of the file.
const settings = { keyType: 'rsa' };

export function run() {
  return generateKeyPairSync(settings.keyType, { modulusLength: 3072 });
}
