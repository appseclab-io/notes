// Make an SLH-DSA key pair. No name for the module: the require call used in place. The name looked up in an object of the file, by its NIST category.
const SIGNATURE_BY_CATEGORY = { 1: 'slh-dsa-shake-128f', 3: 'slh-dsa-shake-192f', 5: 'slh-dsa-shake-256f' };

function run() {
  return require('node:crypto').generateKeyPairSync(SIGNATURE_BY_CATEGORY[5]);
}

module.exports = { run };
