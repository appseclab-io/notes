// Make an RSA key pair of 3,072 bits. No name for the module: the require call used in place. The options returned by a function.
function keyOptions() {
  return { modulusLength: 3072 };
}

function run() {
  return require('node:crypto').generateKeyPairSync('rsa', keyOptions());
}

module.exports = { run };
