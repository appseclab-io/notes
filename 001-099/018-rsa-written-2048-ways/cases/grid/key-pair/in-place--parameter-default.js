// Make an RSA key pair of 3,072 bits. No name for the module: the require call used in place. The name in a parameter with a default value.
function run(_input, type = 'rsa') {
  return require('node:crypto').generateKeyPairSync(type, { modulusLength: 3072 });
}

module.exports = { run };
