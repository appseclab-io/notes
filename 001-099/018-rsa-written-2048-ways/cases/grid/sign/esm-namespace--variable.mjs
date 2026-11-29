import * as crypto from 'node:crypto';

// Sign with RSA: PKCS #1 v1.5 and SHA-256. ES module, namespace import. The name in a variable set on another line.
export function run({ privateKey, data }) {
  let algorithm;
  algorithm = 'RSA-SHA256';
  return crypto.createSign(algorithm).update(data).sign(privateKey);
}
