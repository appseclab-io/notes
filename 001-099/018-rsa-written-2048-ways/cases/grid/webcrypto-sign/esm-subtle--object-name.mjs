import { subtle } from 'node:crypto';

// Sign with RSA through WebCrypto: RSA-PSS. ES module, subtle imported by name. The object under a name, inside the function.
export function run({ signingKey, data }) {
  const algorithm = { name: 'RSA-PSS', saltLength: 32 };
  return subtle.sign(algorithm, signingKey, data);
}
