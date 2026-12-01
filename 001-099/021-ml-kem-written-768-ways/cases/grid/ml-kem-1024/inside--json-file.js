const settings = require('./settings.json');

// Make an ML-KEM key pair. require inside the function. The name from a JSON file of the project.
function run() {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync(settings.kem);
}

module.exports = { run };
