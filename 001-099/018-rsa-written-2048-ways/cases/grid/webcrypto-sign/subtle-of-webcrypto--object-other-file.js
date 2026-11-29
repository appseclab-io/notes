const { subtle } = require('node:crypto').webcrypto;
const { RSA_PSS } = require('./settings.js');

// Sign with RSA through WebCrypto: RSA-PSS. subtle taken from webcrypto of the module. The object from another file of the project.
function run({ signingKey, data }) {
  return subtle.sign(RSA_PSS, signingKey, data);
}

module.exports = { run };
