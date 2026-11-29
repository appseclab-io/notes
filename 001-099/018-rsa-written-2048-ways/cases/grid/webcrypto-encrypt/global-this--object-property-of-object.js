// Encrypt with RSA through WebCrypto: RSA-OAEP. globalThis.crypto. The object in a property of an object of the file.
const settings = { sealing: { name: 'RSA-OAEP' } };

function run({ encryptionKey, secret }) {
  return globalThis.crypto.subtle.encrypt(settings.sealing, encryptionKey, secret);
}

module.exports = { run };
