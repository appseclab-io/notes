// Encrypt with RSA through WebCrypto: RSA-OAEP. The global crypto, with no import. The name as two strings joined with +.
function run({ encryptionKey, secret }) {
  return crypto.subtle.encrypt({ name: 'RSA-' + 'OAEP' }, encryptionKey, secret);
}

module.exports = { run };
