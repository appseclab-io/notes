const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an RSA key pair of 3,072 bits. The function as a property of the require call. The name from an environment variable, with a default.
function run() {
  return generateKeyPairSync(process.env.KEY_TYPE || 'rsa', { modulusLength: 3072 });
}

module.exports = { run };
