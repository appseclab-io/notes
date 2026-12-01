const crypto = require('node:crypto');
const settings = require('./settings.json');

// Make an ML-KEM key pair. The control: const crypto = require('node:crypto'). The name from a JSON file of the project.
function run() {
  return crypto.generateKeyPairSync(settings.kem);
}

module.exports = { run };
