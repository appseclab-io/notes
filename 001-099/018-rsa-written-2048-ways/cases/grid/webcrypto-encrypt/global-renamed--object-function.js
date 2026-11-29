const webCrypto = globalThis.crypto;

// Encrypt with RSA through WebCrypto: RSA-OAEP. The global under another name. The object returned by a function.
function sealingAlgorithm() {
  return { name: 'RSA-OAEP' };
}

function run({ encryptionKey, secret }) {
  return webCrypto.subtle.encrypt(sealingAlgorithm(), encryptionKey, secret);
}

module.exports = { run };
