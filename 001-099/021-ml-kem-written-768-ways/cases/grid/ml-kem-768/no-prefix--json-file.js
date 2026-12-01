const crypto = require('crypto');
const settings = require('./settings.json');

// Make an ML-KEM key pair. require('crypto'), without the node: prefix. The name from a JSON file of the project.
function run() {
  return crypto.generateKeyPairSync(settings.kem);
}

module.exports = { run };
