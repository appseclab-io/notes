// Make an RSA key pair of 3,072 bits. require inside the function. The options spread from defaults.
const BASE = { modulusLength: 3072 };

function run() {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync('rsa', { ...BASE });
}

module.exports = { run };
