// Make an SLH-DSA key pair. require inside the function. One of two names, by a flag the run leaves unset.
function run(_input, fallback) {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync(fallback ? 'slh-dsa-sha2-256f' : 'slh-dsa-sha2-128f');
}

module.exports = { run };
