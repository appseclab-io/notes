const { generateKeyPairSync } = require('node:crypto');
const settings = require('./settings.json');

// Make an SLH-DSA key pair. The function taken by name from the module. The name from a JSON file of the project.
function run() {
  return generateKeyPairSync(settings.signature);
}

module.exports = { run };
