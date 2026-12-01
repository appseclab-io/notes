const settings = require('./settings.js');

// Make an ML-KEM key pair. require inside the function. The name from another module of the project.
function run() {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync(settings.kem);
}

module.exports = { run };
