// Make an ML-KEM key pair. No name for the module: the require call used in place. The name in a template literal, with the level as a number.
function run() {
  const level = 1024;
  return require('node:crypto').generateKeyPairSync(`ml-kem-${level}`);
}

module.exports = { run };
