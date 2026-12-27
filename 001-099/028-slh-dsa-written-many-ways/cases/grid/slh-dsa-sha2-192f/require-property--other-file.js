const generateKeyPairSync = require('node:crypto').generateKeyPairSync;
const settings = require('./settings.js');

// Make an SLH-DSA key pair. The function as a property of the require call. The name from another module of the project.
function run() {
  return generateKeyPairSync(settings.signature);
}

module.exports = { run };
