// Make an SLH-DSA key pair. No name for the module: the require call used in place. The name as an item of a list of the file, by its index.
const SIGNATURES = ['slh-dsa-shake-128s', 'slh-dsa-shake-192s', 'slh-dsa-shake-256s'];

function run() {
  return require('node:crypto').generateKeyPairSync(SIGNATURES[2]);
}

module.exports = { run };
