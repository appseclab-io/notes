// Make an ML-KEM key pair. No name for the module: the require call used in place. One of two names, by a flag the run leaves unset.
function run(_input, fallback) {
  return require('node:crypto').generateKeyPairSync(fallback ? 'ml-kem-512' : 'ml-kem-768');
}

module.exports = { run };
