// Encrypt with RSA through WebCrypto: RSA-OAEP. The global crypto, with no import. The control: written in the call.
function run({ encryptionKey, secret }) {
  return crypto.subtle.encrypt({ name: 'RSA-OAEP' }, encryptionKey, secret);
}

module.exports = { run };
