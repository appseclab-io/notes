const crypto = require('crypto');

// Make an SLH-DSA key pair. require('crypto'), without the node: prefix. One of two names, by a flag the run leaves unset.
function run(_input, fallback) {
  return crypto.generateKeyPairSync(fallback ? 'slh-dsa-shake-128s' : 'slh-dsa-shake-192s');
}

module.exports = { run };
