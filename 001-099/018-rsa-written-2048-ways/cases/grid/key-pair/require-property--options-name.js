const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an RSA key pair of 3,072 bits. The function as a property of the require call. The options under a name.
function run() {
  const options = { modulusLength: 3072 };
  return generateKeyPairSync('rsa', options);
}

module.exports = { run };
