const { generateKeyPairSync } = require('node:crypto');

// Make an RSA key pair of 3,072 bits. The function taken by name from the module. The options returned by a function.
function keyOptions() {
  return { modulusLength: 3072 };
}

function run() {
  return generateKeyPairSync('rsa', keyOptions());
}

module.exports = { run };
