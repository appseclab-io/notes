// Make an SLH-DSA key pair. require inside the function. One of two names, by a flag the run leaves unset.
function run(_input, fallback) {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync(fallback ? 'slh-dsa-sha2-192s' : 'slh-dsa-sha2-256s');
}

module.exports = { run };
