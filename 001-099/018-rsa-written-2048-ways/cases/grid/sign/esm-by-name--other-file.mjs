import { createSign } from 'node:crypto';
import settings from './settings.mjs';

// Sign with RSA: PKCS #1 v1.5 and SHA-256. ES module, the function imported by name. The name from another file of the project.
export function run({ privateKey, data }) {
  return createSign(settings.signature).update(data).sign(privateKey);
}
