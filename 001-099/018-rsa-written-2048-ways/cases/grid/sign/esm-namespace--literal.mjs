import * as crypto from 'node:crypto';

// Sign with RSA: PKCS #1 v1.5 and SHA-256. ES module, namespace import. The control: written in the call.
export function run({ privateKey, data }) {
  return crypto.createSign('RSA-SHA256').update(data).sign(privateKey);
}
