// Make an SLH-DSA key pair. No name for the module: the require call used in place. The name from an environment variable the run does not set, with the same name as the default.
function run() {
  return require('node:crypto').generateKeyPairSync(process.env.SIGNATURE_ALGORITHM || 'slh-dsa-shake-192f');
}

module.exports = { run };
