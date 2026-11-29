const { webcrypto } = require('crypto');

// Sign with RSA through WebCrypto: RSA-PSS. webcrypto taken by name from require('crypto'). The object under a name, inside the function.
function run({ signingKey, data }) {
  const algorithm = { name: 'RSA-PSS', saltLength: 32 };
  return webcrypto.subtle.sign(algorithm, signingKey, data);
}

module.exports = { run };
