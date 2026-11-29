const subtle = crypto.subtle;

// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle of the global kept in a constant. The object returned by a function.
function sealingAlgorithm() {
  return { name: 'RSA-OAEP' };
}

function run({ encryptionKey, secret }) {
  return subtle.encrypt(sealingAlgorithm(), encryptionKey, secret);
}

module.exports = { run };
