// Encrypt with RSA through WebCrypto: RSA-OAEP. The global crypto, with no import. The object in a property of an object of the file.
const settings = { sealing: { name: 'RSA-OAEP' } };

function run({ encryptionKey, secret }) {
  return crypto.subtle.encrypt(settings.sealing, encryptionKey, secret);
}

module.exports = { run };
