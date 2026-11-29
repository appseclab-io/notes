const { webcrypto } = require('crypto');

// Sign with RSA through WebCrypto: RSA-PSS. webcrypto taken by name from require('crypto'). The object in a property of an object of the file.
const settings = { signing: { name: 'RSA-PSS', saltLength: 32 } };

function run({ signingKey, data }) {
  return webcrypto.subtle.sign(settings.signing, signingKey, data);
}

module.exports = { run };
