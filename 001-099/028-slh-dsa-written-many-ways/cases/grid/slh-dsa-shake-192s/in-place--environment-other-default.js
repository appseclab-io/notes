// Make an SLH-DSA key pair. No name for the module: the require call used in place. The name from an environment variable the run sets. The default in the code is another level.
function run() {
  return require('node:crypto').generateKeyPairSync(process.env.SIGNATURE_ALGORITHM || 'slh-dsa-shake-128s');
}

module.exports = { run };
