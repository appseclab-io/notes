import * as crypto from 'node:crypto';

// Sign with RSA: PKCS #1 v1.5 and SHA-256. ES module, namespace import. The name turned to lower case in the call.
export function run({ privateKey, data }) {
  return crypto.createSign('RSA-SHA256'.toLowerCase()).update(data).sign(privateKey);
}
