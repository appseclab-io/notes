const { subtle } = globalThis.crypto;

// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle taken by name from the global. The object returned by a function.
function sealingAlgorithm() {
  return { name: 'RSA-OAEP' };
}

function run({ encryptionKey, secret }) {
  return subtle.encrypt(sealingAlgorithm(), encryptionKey, secret);
}

module.exports = { run };
