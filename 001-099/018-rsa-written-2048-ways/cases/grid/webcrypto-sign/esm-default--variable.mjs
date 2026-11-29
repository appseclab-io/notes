import crypto from 'node:crypto';

// Sign with RSA through WebCrypto: RSA-PSS. ES module, default import of the module. The name in a variable set on another line.
export function run({ signingKey, data }) {
  let name;
  name = 'RSA-PSS';
  return crypto.subtle.sign({ name: name, saltLength: 32 }, signingKey, data);
}
