// Make an SLH-DSA key pair. No name for the module: the require call used in place. The name as two strings joined with +.
function run() {
  return require('node:crypto').generateKeyPairSync('slh-dsa-shake-' + '192s');
}

module.exports = { run };
