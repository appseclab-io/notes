const settings = require('./settings.json');

// Make an SLH-DSA key pair. require inside the function. The name from a JSON file of the project.
function run() {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync(settings.signature);
}

module.exports = { run };
