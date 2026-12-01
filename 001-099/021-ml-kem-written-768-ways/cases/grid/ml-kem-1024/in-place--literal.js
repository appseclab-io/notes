// Make an ML-KEM key pair. No name for the module: the require call used in place. The control: the name written in the call.
function run() {
  return require('node:crypto').generateKeyPairSync('ml-kem-1024');
}

module.exports = { run };
