const crypto = require('./lib/crypto.js');
const settings = require('./settings.json');

// Make an ML-KEM key pair. The module re-exported by a file of the project. The name from a JSON file of the project.
function run() {
  return crypto.generateKeyPairSync(settings.kem);
}

module.exports = { run };
