import * as crypto from 'node:crypto';

// Sign with RSA: PKCS #1 v1.5 and SHA-256. ES module, namespace import. The name as the first item of a list.
const ALLOWED = ['RSA-SHA256', 'RSA-SHA512'];

export function run({ privateKey, data }) {
  return crypto.createSign(ALLOWED[0]).update(data).sign(privateKey);
}
