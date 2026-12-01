// Make an ML-KEM key pair. No name for the module: the require call used in place. The name as two strings joined with +.
function run() {
  return require('node:crypto').generateKeyPairSync('ml-kem-' + '1024');
}

module.exports = { run };
