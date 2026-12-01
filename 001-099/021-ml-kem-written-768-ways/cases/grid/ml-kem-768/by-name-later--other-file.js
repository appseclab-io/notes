const crypto = require('node:crypto');
const settings = require('./settings.js');

const { generateKeyPairSync } = crypto;

// Make an ML-KEM key pair. The function taken by name on a later line. The name from another module of the project.
function run() {
  return generateKeyPairSync(settings.kem);
}

module.exports = { run };
