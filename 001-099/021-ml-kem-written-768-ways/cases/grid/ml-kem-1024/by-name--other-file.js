const { generateKeyPairSync } = require('node:crypto');
const settings = require('./settings.js');

// Make an ML-KEM key pair. The function taken by name from the module. The name from another module of the project.
function run() {
  return generateKeyPairSync(settings.kem);
}

module.exports = { run };
