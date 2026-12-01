const generateKeyPairSync = require('node:crypto').generateKeyPairSync;
const settings = require('./settings.js');

// Make an ML-KEM key pair. The function as a property of the require call. The name from another module of the project.
function run() {
  return generateKeyPairSync(settings.kem);
}

module.exports = { run };
