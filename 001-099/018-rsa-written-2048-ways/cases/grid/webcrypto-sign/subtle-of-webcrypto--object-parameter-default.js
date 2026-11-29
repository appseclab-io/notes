const { subtle } = require('node:crypto').webcrypto;

// Sign with RSA through WebCrypto: RSA-PSS. subtle taken from webcrypto of the module. The object in a parameter with a default value.
function run({ signingKey, data }, algorithm = { name: 'RSA-PSS', saltLength: 32 }) {
  return subtle.sign(algorithm, signingKey, data);
}

module.exports = { run };
