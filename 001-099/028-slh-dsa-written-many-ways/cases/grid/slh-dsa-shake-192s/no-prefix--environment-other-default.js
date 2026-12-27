const crypto = require('crypto');

// Make an SLH-DSA key pair. require('crypto'), without the node: prefix. The name from an environment variable the run sets. The default in the code is another level.
function run() {
  return crypto.generateKeyPairSync(process.env.SIGNATURE_ALGORITHM || 'slh-dsa-shake-128s');
}

module.exports = { run };
