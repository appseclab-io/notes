const crypto = require('node:crypto');

const { generateKeyPairSync } = crypto;

// Make an RSA key pair of 3,072 bits. The function taken by name on a later line. The name in a variable set on another line.
function run() {
  let type;
  type = 'rsa';
  return generateKeyPairSync(type, { modulusLength: 3072 });
}

module.exports = { run };
