const settings = require('./settings.json');

// Make an RSA key pair of 3,072 bits. No name for the module: the require call used in place. The name from a JSON file of the project.
function run() {
  return require('node:crypto').generateKeyPairSync(settings.keyType, { modulusLength: 3072 });
}

module.exports = { run };
