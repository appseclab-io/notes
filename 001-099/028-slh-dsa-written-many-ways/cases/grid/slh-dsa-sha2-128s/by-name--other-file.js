const { generateKeyPairSync } = require('node:crypto');
const settings = require('./settings.js');

// Make an SLH-DSA key pair. The function taken by name from the module. The name from another module of the project.
function run() {
  return generateKeyPairSync(settings.signature);
}

module.exports = { run };
