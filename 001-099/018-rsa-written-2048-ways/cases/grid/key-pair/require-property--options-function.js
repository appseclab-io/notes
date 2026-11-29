const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an RSA key pair of 3,072 bits. The function as a property of the require call. The options returned by a function.
function keyOptions() {
  return { modulusLength: 3072 };
}

function run() {
  return generateKeyPairSync('rsa', keyOptions());
}

module.exports = { run };
