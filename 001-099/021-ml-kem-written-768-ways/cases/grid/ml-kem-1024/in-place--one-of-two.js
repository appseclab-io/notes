// Make an ML-KEM key pair. No name for the module: the require call used in place. One of two names, by a flag the run leaves unset.
function run(_input, fallback) {
  return require('node:crypto').generateKeyPairSync(fallback ? 'ml-kem-768' : 'ml-kem-1024');
}

module.exports = { run };
