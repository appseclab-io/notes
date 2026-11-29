import { createSign } from 'node:crypto';

// Sign with RSA: PKCS #1 v1.5 and SHA-256. ES module, the function imported by name. The name in a property of an object of the file.
const settings = { signature: 'RSA-SHA256' };

export function run({ privateKey, data }) {
  return createSign(settings.signature).update(data).sign(privateKey);
}
