import * as crypto from 'node:crypto';

// Sign with RSA: PKCS #1 v1.5 and SHA-256. ES module, namespace import. The name in a property of a frozen object.
const settings = Object.freeze({ signature: 'RSA-SHA256' });

export function run({ privateKey, data }) {
  return crypto.createSign(settings.signature).update(data).sign(privateKey);
}
