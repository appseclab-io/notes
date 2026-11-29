// Sign with RSA through WebCrypto: RSA-PSS. TypeScript, the global, with types. The object returned by a function.
function signingAlgorithm() {
  return { name: 'RSA-PSS', saltLength: 32 };
}

export function run({ signingKey, data }: { signingKey: CryptoKey; data: BufferSource }) {
  return crypto.subtle.sign(signingAlgorithm(), signingKey, data);
}
