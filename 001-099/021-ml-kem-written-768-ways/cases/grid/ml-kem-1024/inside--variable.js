// Make an ML-KEM key pair. require inside the function. The name in a variable set on another line.
function run() {
  const crypto = require('node:crypto');
  let type;
  type = 'ml-kem-1024';
  return crypto.generateKeyPairSync(type);
}

module.exports = { run };
