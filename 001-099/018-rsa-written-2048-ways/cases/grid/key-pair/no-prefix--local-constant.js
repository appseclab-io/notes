const crypto = require('crypto');

// Make an RSA key pair of 3,072 bits. require('crypto'), without the node: prefix. The name in a constant inside the function.
function run() {
  const type = 'rsa';
  return crypto.generateKeyPairSync(type, { modulusLength: 3072 });
}

module.exports = { run };
