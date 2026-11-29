// Sign with RSA through WebCrypto: RSA-PSS. TypeScript, the global, with types. The object as the first item of a list.
const CHOICES = [{ name: 'RSA-PSS', saltLength: 32 }];

export function run({ signingKey, data }: { signingKey: CryptoKey; data: BufferSource }) {
  return crypto.subtle.sign(CHOICES[0], signingKey, data);
}
