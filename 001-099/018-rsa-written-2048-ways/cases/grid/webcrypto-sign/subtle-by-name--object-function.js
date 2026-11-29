const { subtle } = require('node:crypto');

// Sign with RSA through WebCrypto: RSA-PSS. subtle taken by name from the module. The object returned by a function.
function signingAlgorithm() {
  return { name: 'RSA-PSS', saltLength: 32 };
}

function run({ signingKey, data }) {
  return subtle.sign(signingAlgorithm(), signingKey, data);
}

module.exports = { run };
