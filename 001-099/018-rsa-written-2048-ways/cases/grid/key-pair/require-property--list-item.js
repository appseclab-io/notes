const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an RSA key pair of 3,072 bits. The function as a property of the require call. The name as the first item of a list.
const ALLOWED = ['rsa', 'rsa-pss'];

function run() {
  return generateKeyPairSync(ALLOWED[0], { modulusLength: 3072 });
}

module.exports = { run };
