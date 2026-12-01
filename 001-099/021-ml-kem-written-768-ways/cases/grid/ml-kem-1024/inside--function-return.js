// Make an ML-KEM key pair. require inside the function. The name returned by a function of the file.
function kemName() {
  return 'ml-kem-1024';
}

function run() {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync(kemName());
}

module.exports = { run };
