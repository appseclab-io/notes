import { RSA_PSS } from './settings.mjs';

// Sign with RSA through WebCrypto: RSA-PSS. TypeScript, the global, with types. The object from another file of the project.
export function run({ signingKey, data }: { signingKey: CryptoKey; data: BufferSource }) {
  return crypto.subtle.sign(RSA_PSS, signingKey, data);
}
