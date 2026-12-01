// Make an ML-KEM key pair. No name for the module: the require call used in place. The name returned by a function of the file.
function kemName() {
  return 'ml-kem-1024';
}

function run() {
  return require('node:crypto').generateKeyPairSync(kemName());
}

module.exports = { run };
