// Make an ML-KEM key pair. require inside the function. The name in a parameter with a default value.
function run(_input, type = 'ml-kem-1024') {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync(type);
}

module.exports = { run };
