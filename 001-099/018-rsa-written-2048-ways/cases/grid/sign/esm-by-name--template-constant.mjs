import { createSign } from 'node:crypto';

// Sign with RSA: PKCS #1 v1.5 and SHA-256. ES module, the function imported by name. The name in a template literal with a constant inside.
export function run({ privateKey, data }) {
  const bits = 256;
  return createSign(`RSA-SHA${bits}`).update(data).sign(privateKey);
}
