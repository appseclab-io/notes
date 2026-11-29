// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle taken inside the function. The object returned by a function.
function sealingAlgorithm() {
  return { name: 'RSA-OAEP' };
}

function run({ encryptionKey, secret }) {
  const { subtle } = crypto;
  return subtle.encrypt(sealingAlgorithm(), encryptionKey, secret);
}

module.exports = { run };
