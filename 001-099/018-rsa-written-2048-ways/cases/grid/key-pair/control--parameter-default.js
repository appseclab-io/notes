const crypto = require('node:crypto');

// Make an RSA key pair of 3,072 bits. The control: const crypto = require('node:crypto'). The name in a parameter with a default value.
function run(_input, type = 'rsa') {
  return crypto.generateKeyPairSync(type, { modulusLength: 3072 });
}

module.exports = { run };
