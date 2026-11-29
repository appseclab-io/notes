import crypto from 'node:crypto';
import { RSA_PSS } from './settings.mjs';

// Sign with RSA through WebCrypto: RSA-PSS. ES module, default import of the module. The object from another file of the project.
export function run({ signingKey, data }) {
  return crypto.subtle.sign(RSA_PSS, signingKey, data);
}
