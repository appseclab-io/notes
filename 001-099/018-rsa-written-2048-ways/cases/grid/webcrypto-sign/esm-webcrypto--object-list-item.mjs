import { webcrypto } from 'node:crypto';

// Sign with RSA through WebCrypto: RSA-PSS. ES module, webcrypto imported by name. The object as the first item of a list.
const CHOICES = [{ name: 'RSA-PSS', saltLength: 32 }];

export function run({ signingKey, data }) {
  return webcrypto.subtle.sign(CHOICES[0], signingKey, data);
}
