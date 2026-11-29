const crypto = require('node:crypto');

// Encrypt with RSA through WebCrypto: RSA-OAEP. The control: crypto.subtle of require('node:crypto'). The object in a property of an object of the file.
const settings = { sealing: { name: 'RSA-OAEP' } };

function run({ encryptionKey, secret }) {
  return crypto.subtle.encrypt(settings.sealing, encryptionKey, secret);
}

module.exports = { run };
