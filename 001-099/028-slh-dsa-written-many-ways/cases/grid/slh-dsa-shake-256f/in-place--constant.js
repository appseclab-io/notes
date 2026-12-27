// Make an SLH-DSA key pair. No name for the module: the require call used in place. The name in a constant of the file.
const SIGNATURE = 'slh-dsa-shake-256f';

function run() {
  return require('node:crypto').generateKeyPairSync(SIGNATURE);
}

module.exports = { run };
