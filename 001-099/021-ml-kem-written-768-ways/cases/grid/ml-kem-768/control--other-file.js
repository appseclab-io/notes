const crypto = require('node:crypto');
const settings = require('./settings.js');

// Make an ML-KEM key pair. The control: const crypto = require('node:crypto'). The name from another module of the project.
function run() {
  return crypto.generateKeyPairSync(settings.kem);
}

module.exports = { run };
