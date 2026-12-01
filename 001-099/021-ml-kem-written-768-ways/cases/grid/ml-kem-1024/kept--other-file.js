const crypto = require('node:crypto');
const settings = require('./settings.js');

const makeKeys = crypto.generateKeyPairSync;

// Make an ML-KEM key pair. The function kept in a variable. The name from another module of the project.
function run() {
  return makeKeys(settings.kem);
}

module.exports = { run };
