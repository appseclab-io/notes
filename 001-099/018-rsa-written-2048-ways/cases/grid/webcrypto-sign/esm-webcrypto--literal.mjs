import { webcrypto } from 'node:crypto';

// Sign with RSA through WebCrypto: RSA-PSS. ES module, webcrypto imported by name. The control: written in the call.
export function run({ signingKey, data }) {
  return webcrypto.subtle.sign({ name: 'RSA-PSS', saltLength: 32 }, signingKey, data);
}
