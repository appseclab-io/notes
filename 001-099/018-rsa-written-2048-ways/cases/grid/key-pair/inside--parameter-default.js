// Make an RSA key pair of 3,072 bits. require inside the function. The name in a parameter with a default value.
function run(_input, type = 'rsa') {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync(type, { modulusLength: 3072 });
}

module.exports = { run };
