// Make an RSA key pair of 3,072 bits. No name for the module: the require call used in place. The name in a property of an object of the file.
const settings = { keyType: 'rsa' };

function run() {
  return require('node:crypto').generateKeyPairSync(settings.keyType, { modulusLength: 3072 });
}

module.exports = { run };
