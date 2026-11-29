import * as crypto from 'node:crypto';

// Sign with RSA: PKCS #1 v1.5 and SHA-256. ES module, namespace import. The name from an environment variable, with a default.
export function run({ privateKey, data }) {
  return crypto.createSign(process.env.SIGNATURE || 'RSA-SHA256').update(data).sign(privateKey);
}
