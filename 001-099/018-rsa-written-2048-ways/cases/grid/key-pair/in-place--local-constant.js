// Make an RSA key pair of 3,072 bits. No name for the module: the require call used in place. The name in a constant inside the function.
function run() {
  const type = 'rsa';
  return require('node:crypto').generateKeyPairSync(type, { modulusLength: 3072 });
}

module.exports = { run };
