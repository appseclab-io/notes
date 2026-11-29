// Encrypt with RSA through WebCrypto: RSA-OAEP. globalThis.crypto. The object under a name, inside the function.
function run({ encryptionKey, secret }) {
  const algorithm = { name: 'RSA-OAEP' };
  return globalThis.crypto.subtle.encrypt(algorithm, encryptionKey, secret);
}

module.exports = { run };
