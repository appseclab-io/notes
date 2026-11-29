const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an RSA key pair of 3,072 bits. The function as a property of the require call. The control: written in the call.
function run() {
  return generateKeyPairSync('rsa', { modulusLength: 3072 });
}

module.exports = { run };
