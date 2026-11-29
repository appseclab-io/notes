// Make an RSA key pair of 3,072 bits. require inside the function. The name from an environment variable, with a default.
function run() {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync(process.env.KEY_TYPE || 'rsa', { modulusLength: 3072 });
}

module.exports = { run };
