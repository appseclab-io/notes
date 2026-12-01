// Make an ML-KEM key pair. No name for the module: the require call used in place. The name from an environment variable the run sets. The default in the code is another level.
function run() {
  return require('node:crypto').generateKeyPairSync(process.env.KEM_ALGORITHM || 'ml-kem-1024');
}

module.exports = { run };
