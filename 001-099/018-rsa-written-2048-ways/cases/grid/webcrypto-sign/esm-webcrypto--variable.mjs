import { webcrypto } from 'node:crypto';

// Sign with RSA through WebCrypto: RSA-PSS. ES module, webcrypto imported by name. The name in a variable set on another line.
export function run({ signingKey, data }) {
  let name;
  name = 'RSA-PSS';
  return webcrypto.subtle.sign({ name: name, saltLength: 32 }, signingKey, data);
}
