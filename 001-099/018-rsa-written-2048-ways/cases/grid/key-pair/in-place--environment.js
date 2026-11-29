// Make an RSA key pair of 3,072 bits. No name for the module: the require call used in place. The name from an environment variable, with a default.
function run() {
  return require('node:crypto').generateKeyPairSync(process.env.KEY_TYPE || 'rsa', { modulusLength: 3072 });
}

module.exports = { run };
