const crypto = require('node:crypto');
const settings = require('./settings.js');

// Make an SLH-DSA key pair. The control: const crypto = require('node:crypto'). The name from another module of the project.
function run() {
  return crypto.generateKeyPairSync(settings.signature);
}

module.exports = { run };
