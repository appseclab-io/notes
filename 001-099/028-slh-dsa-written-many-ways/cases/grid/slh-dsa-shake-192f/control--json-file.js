const crypto = require('node:crypto');
const settings = require('./settings.json');

// Make an SLH-DSA key pair. The control: const crypto = require('node:crypto'). The name from a JSON file of the project.
function run() {
  return crypto.generateKeyPairSync(settings.signature);
}

module.exports = { run };
