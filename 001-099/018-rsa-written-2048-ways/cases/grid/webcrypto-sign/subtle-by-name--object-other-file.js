const { subtle } = require('node:crypto');
const { RSA_PSS } = require('./settings.js');

// Sign with RSA through WebCrypto: RSA-PSS. subtle taken by name from the module. The object from another file of the project.
function run({ signingKey, data }) {
  return subtle.sign(RSA_PSS, signingKey, data);
}

module.exports = { run };
