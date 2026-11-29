const generateKeyPairSync = require('node:crypto').generateKeyPairSync;
const settings = require('./settings.js');

// Make an RSA key pair of 3,072 bits. The function as a property of the require call. The name from another file of the project.
function run() {
  return generateKeyPairSync(settings.keyType, { modulusLength: 3072 });
}

module.exports = { run };
