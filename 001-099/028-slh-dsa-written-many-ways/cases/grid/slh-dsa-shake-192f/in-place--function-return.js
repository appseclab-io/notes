// Make an SLH-DSA key pair. No name for the module: the require call used in place. The name returned by a function of the file.
function signatureName() {
  return 'slh-dsa-shake-192f';
}

function run() {
  return require('node:crypto').generateKeyPairSync(signatureName());
}

module.exports = { run };
