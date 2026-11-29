const { subtle } = require('node:crypto');

// Sign with RSA through WebCrypto: RSA-PSS. subtle taken by name from the module. The object under a name, inside the function.
function run({ signingKey, data }) {
  const algorithm = { name: 'RSA-PSS', saltLength: 32 };
  return subtle.sign(algorithm, signingKey, data);
}

module.exports = { run };
