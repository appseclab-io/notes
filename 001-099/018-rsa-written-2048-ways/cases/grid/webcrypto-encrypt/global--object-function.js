// Encrypt with RSA through WebCrypto: RSA-OAEP. The global crypto, with no import. The object returned by a function.
function sealingAlgorithm() {
  return { name: 'RSA-OAEP' };
}

function run({ encryptionKey, secret }) {
  return crypto.subtle.encrypt(sealingAlgorithm(), encryptionKey, secret);
}

module.exports = { run };
