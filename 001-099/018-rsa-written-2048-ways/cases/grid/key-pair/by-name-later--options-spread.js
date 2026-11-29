const crypto = require('node:crypto');

const { generateKeyPairSync } = crypto;

// Make an RSA key pair of 3,072 bits. The function taken by name on a later line. The options spread from defaults.
const BASE = { modulusLength: 3072 };

function run() {
  return generateKeyPairSync('rsa', { ...BASE });
}

module.exports = { run };
