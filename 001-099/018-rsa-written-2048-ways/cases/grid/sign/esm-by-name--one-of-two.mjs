import { createSign } from 'node:crypto';

// Sign with RSA: PKCS #1 v1.5 and SHA-256. ES module, the function imported by name. One of two names, both RSA.
export function run({ privateKey, data }, other) {
  return createSign(other ? 'RSA-SHA512' : 'RSA-SHA256').update(data).sign(privateKey);
}
