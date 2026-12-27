const generateKeyPairSync = require('node:crypto').generateKeyPairSync;
const settings = require('./settings.json');

// Make an SLH-DSA key pair. The function as a property of the require call. The name from a JSON file of the project.
function run() {
  return generateKeyPairSync(settings.signature);
}

module.exports = { run };
