// Make an SLH-DSA key pair. require inside the function. The name in a parameter with a default value.
function run(_input, type = 'slh-dsa-shake-256f') {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync(type);
}

module.exports = { run };
