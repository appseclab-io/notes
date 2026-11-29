const crypto = require('crypto');

// Make an RSA key pair of 3,072 bits. require('crypto'), without the node: prefix. The options under a name.
function run() {
  const options = { modulusLength: 3072 };
  return crypto.generateKeyPairSync('rsa', options);
}

module.exports = { run };
