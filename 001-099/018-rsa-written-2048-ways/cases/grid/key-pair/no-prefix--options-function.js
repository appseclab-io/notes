const crypto = require('crypto');

// Make an RSA key pair of 3,072 bits. require('crypto'), without the node: prefix. The options returned by a function.
function keyOptions() {
  return { modulusLength: 3072 };
}

function run() {
  return crypto.generateKeyPairSync('rsa', keyOptions());
}

module.exports = { run };
