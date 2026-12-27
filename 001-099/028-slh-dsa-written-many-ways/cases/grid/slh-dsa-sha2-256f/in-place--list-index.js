// Make an SLH-DSA key pair. No name for the module: the require call used in place. The name as an item of a list of the file, by its index.
const SIGNATURES = ['slh-dsa-sha2-128f', 'slh-dsa-sha2-192f', 'slh-dsa-sha2-256f'];

function run() {
  return require('node:crypto').generateKeyPairSync(SIGNATURES[2]);
}

module.exports = { run };
