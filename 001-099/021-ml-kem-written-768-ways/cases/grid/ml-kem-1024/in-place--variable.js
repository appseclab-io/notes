// Make an ML-KEM key pair. No name for the module: the require call used in place. The name in a variable set on another line.
function run() {
  let type;
  type = 'ml-kem-1024';
  return require('node:crypto').generateKeyPairSync(type);
}

module.exports = { run };
