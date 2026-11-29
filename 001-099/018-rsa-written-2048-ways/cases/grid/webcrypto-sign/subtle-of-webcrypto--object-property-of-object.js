const { subtle } = require('node:crypto').webcrypto;

// Sign with RSA through WebCrypto: RSA-PSS. subtle taken from webcrypto of the module. The object in a property of an object of the file.
const settings = { signing: { name: 'RSA-PSS', saltLength: 32 } };

function run({ signingKey, data }) {
  return subtle.sign(settings.signing, signingKey, data);
}

module.exports = { run };
