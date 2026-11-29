const { webcrypto } = require('node:crypto');

// Sign with RSA through WebCrypto: RSA-PSS. webcrypto taken by name from the module. The name in a constant of the file.
const ALGORITHM_NAME = 'RSA-PSS';

function run({ signingKey, data }) {
  return webcrypto.subtle.sign({ name: ALGORITHM_NAME, saltLength: 32 }, signingKey, data);
}

module.exports = { run };
