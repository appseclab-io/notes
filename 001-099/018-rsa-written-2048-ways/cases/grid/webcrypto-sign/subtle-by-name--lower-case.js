const { subtle } = require('node:crypto');

// Sign with RSA through WebCrypto: RSA-PSS. subtle taken by name from the module. The name in lower case.
function run({ signingKey, data }) {
  return subtle.sign({ name: 'rsa-pss', saltLength: 32 }, signingKey, data);
}

module.exports = { run };
