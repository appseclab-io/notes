const crypto = require('node:crypto');

const { generateKeyPairSync } = crypto;

// Make an RSA key pair of 3,072 bits. The function taken by name on a later line. The options returned by a function.
function keyOptions() {
  return { modulusLength: 3072 };
}

function run() {
  return generateKeyPairSync('rsa', keyOptions());
}

module.exports = { run };
