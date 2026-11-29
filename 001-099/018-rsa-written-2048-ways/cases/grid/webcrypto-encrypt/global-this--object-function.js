// Encrypt with RSA through WebCrypto: RSA-OAEP. globalThis.crypto. The object returned by a function.
function sealingAlgorithm() {
  return { name: 'RSA-OAEP' };
}

function run({ encryptionKey, secret }) {
  return globalThis.crypto.subtle.encrypt(sealingAlgorithm(), encryptionKey, secret);
}

module.exports = { run };
