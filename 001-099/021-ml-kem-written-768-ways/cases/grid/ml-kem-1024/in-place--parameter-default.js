// Make an ML-KEM key pair. No name for the module: the require call used in place. The name in a parameter with a default value.
function run(_input, type = 'ml-kem-1024') {
  return require('node:crypto').generateKeyPairSync(type);
}

module.exports = { run };
