const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an RSA key pair of 3,072 bits. The function as a property of the require call. The options spread from defaults.
const BASE = { modulusLength: 3072 };

function run() {
  return generateKeyPairSync('rsa', { ...BASE });
}

module.exports = { run };
