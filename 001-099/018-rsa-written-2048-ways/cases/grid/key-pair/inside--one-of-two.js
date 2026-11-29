// Make an RSA key pair of 3,072 bits. require inside the function. One of two names, both RSA.
function run(_input, other) {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync(other ? 'rsa-pss' : 'rsa', { modulusLength: 3072 });
}

module.exports = { run };
