const crypto = require('crypto');

// Make an ML-KEM key pair. require('crypto'), without the node: prefix. The name returned by a function of the file.
function kemName() {
  return 'ml-kem-1024';
}

function run() {
  return crypto.generateKeyPairSync(kemName());
}

module.exports = { run };
