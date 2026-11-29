// Sign with RSA through WebCrypto: RSA-PSS. TypeScript, the global, with types. The object in a property of an object of the file.
const settings = { signing: { name: 'RSA-PSS', saltLength: 32 } };

export function run({ signingKey, data }: { signingKey: CryptoKey; data: BufferSource }) {
  return crypto.subtle.sign(settings.signing, signingKey, data);
}
