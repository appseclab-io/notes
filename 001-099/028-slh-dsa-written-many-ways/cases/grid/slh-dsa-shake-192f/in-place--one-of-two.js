// Make an SLH-DSA key pair. No name for the module: the require call used in place. One of two names, by a flag the run leaves unset.
function run(_input, fallback) {
  return require('node:crypto').generateKeyPairSync(fallback ? 'slh-dsa-shake-128f' : 'slh-dsa-shake-192f');
}

module.exports = { run };
