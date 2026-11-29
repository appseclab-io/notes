import { webcrypto } from 'node:crypto';

// Sign with RSA through WebCrypto: RSA-PSS. ES module, webcrypto imported by name. The name in a constant of the file.
const ALGORITHM_NAME = 'RSA-PSS';

export function run({ signingKey, data }) {
  return webcrypto.subtle.sign({ name: ALGORITHM_NAME, saltLength: 32 }, signingKey, data);
}
