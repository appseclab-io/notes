import * as crypto from 'node:crypto';

// Sign with RSA: PKCS #1 v1.5 and SHA-256. ES module, namespace import. The name in a constant of the file.
const SIGNATURE = 'RSA-SHA256';

export function run({ privateKey, data }) {
  return crypto.createSign(SIGNATURE).update(data).sign(privateKey);
}
