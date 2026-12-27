const crypto = require('crypto');

// Make an SLH-DSA key pair. require('crypto'), without the node: prefix. One of two names, by a flag the run leaves unset.
function run(_input, fallback) {
  return crypto.generateKeyPairSync(fallback ? 'slh-dsa-sha2-256f' : 'slh-dsa-sha2-128f');
}

module.exports = { run };
