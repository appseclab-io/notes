// Make an SLH-DSA key pair. No name for the module: the require call used in place. The control: the name written in the call.
function run() {
  return require('node:crypto').generateKeyPairSync('slh-dsa-shake-256s');
}

module.exports = { run };
