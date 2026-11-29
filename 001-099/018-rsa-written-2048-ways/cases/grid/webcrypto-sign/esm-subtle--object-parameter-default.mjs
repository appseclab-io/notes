import { subtle } from 'node:crypto';

// Sign with RSA through WebCrypto: RSA-PSS. ES module, subtle imported by name. The object in a parameter with a default value.
export function run({ signingKey, data }, algorithm = { name: 'RSA-PSS', saltLength: 32 }) {
  return subtle.sign(algorithm, signingKey, data);
}
