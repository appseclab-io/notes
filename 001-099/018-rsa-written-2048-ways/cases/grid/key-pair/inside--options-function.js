// Make an RSA key pair of 3,072 bits. require inside the function. The options returned by a function.
function keyOptions() {
  return { modulusLength: 3072 };
}

function run() {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync('rsa', keyOptions());
}

module.exports = { run };
