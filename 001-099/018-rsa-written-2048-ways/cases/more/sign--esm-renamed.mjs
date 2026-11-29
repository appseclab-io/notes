import { createSign as signer } from 'node:crypto';

// Sign with RSA: PKCS #1 v1.5 and SHA-256. ES module, the function imported under another name. The control: written in the call.
export function run({ privateKey, data }) {
  return signer('RSA-SHA256').update(data).sign(privateKey);
}
