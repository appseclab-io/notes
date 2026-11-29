const crypto = require('node:crypto');

// Make an RSA key pair of 3,072 bits. The control: const crypto = require('node:crypto'). The name in a variable set on another line.
function run() {
  let type;
  type = 'rsa';
  return crypto.generateKeyPairSync(type, { modulusLength: 3072 });
}

module.exports = { run };
