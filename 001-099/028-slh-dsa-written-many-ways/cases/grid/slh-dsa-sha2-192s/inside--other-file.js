const settings = require('./settings.js');

// Make an SLH-DSA key pair. require inside the function. The name from another module of the project.
function run() {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync(settings.signature);
}

module.exports = { run };
