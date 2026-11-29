// Encrypt with RSA through WebCrypto: RSA-OAEP. The global crypto, with no import. The name from an environment variable, with a default.
function run({ encryptionKey, secret }) {
  return crypto.subtle.encrypt({ name: process.env.SEAL_ALGORITHM || 'RSA-OAEP' }, encryptionKey, secret);
}

module.exports = { run };
