const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an RSA key pair of 3,072 bits. The function as a property of the require call. The name in a parameter with a default value.
function run(_input, type = 'rsa') {
  return generateKeyPairSync(type, { modulusLength: 3072 });
}

module.exports = { run };
