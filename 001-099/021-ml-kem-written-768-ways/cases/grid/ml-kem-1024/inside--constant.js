// Make an ML-KEM key pair. require inside the function. The name in a constant of the file.
const KEM = 'ml-kem-1024';

function run() {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync(KEM);
}

module.exports = { run };
