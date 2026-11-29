const crypto = require('node:crypto');

const { generateKeyPairSync } = crypto;

// Make an RSA key pair of 3,072 bits. The function taken by name on a later line. The name from an environment variable, with a default.
function run() {
  return generateKeyPairSync(process.env.KEY_TYPE || 'rsa', { modulusLength: 3072 });
}

module.exports = { run };
