import { createSign } from 'node:crypto';

// Sign with RSA: PKCS #1 v1.5 and SHA-256. ES module, the function imported by name. The name in a constant of the file.
const SIGNATURE = 'RSA-SHA256';

export function run({ privateKey, data }) {
  return createSign(SIGNATURE).update(data).sign(privateKey);
}
