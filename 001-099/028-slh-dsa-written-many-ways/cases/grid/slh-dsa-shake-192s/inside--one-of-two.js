// Make an SLH-DSA key pair. require inside the function. One of two names, by a flag the run leaves unset.
function run(_input, fallback) {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync(fallback ? 'slh-dsa-shake-128s' : 'slh-dsa-shake-192s');
}

module.exports = { run };
