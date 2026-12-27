// Make an SLH-DSA key pair. No name for the module: the require call used in place. The name as an item of a list of the file, by its index.
const SIGNATURES = ['slh-dsa-sha2-128s', 'slh-dsa-sha2-192s', 'slh-dsa-sha2-256s'];

function run() {
  return require('node:crypto').generateKeyPairSync(SIGNATURES[1]);
}

module.exports = { run };
