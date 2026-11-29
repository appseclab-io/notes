const crypto = require('node:crypto');

// Sign with RSA through WebCrypto: RSA-PSS. The control: crypto.subtle of require('node:crypto'). The object in a property of an object of the file.
const settings = { signing: { name: 'RSA-PSS', saltLength: 32 } };

function run({ signingKey, data }) {
  return crypto.subtle.sign(settings.signing, signingKey, data);
}

module.exports = { run };
