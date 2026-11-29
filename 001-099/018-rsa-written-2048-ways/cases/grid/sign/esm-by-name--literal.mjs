import { createSign } from 'node:crypto';

// Sign with RSA: PKCS #1 v1.5 and SHA-256. ES module, the function imported by name. The control: written in the call.
export function run({ privateKey, data }) {
  return createSign('RSA-SHA256').update(data).sign(privateKey);
}
