// Make an SLH-DSA key pair. No name for the module: the require call used in place. The name in a parameter with a default value.
function run(_input, type = 'slh-dsa-shake-128s') {
  return require('node:crypto').generateKeyPairSync(type);
}

module.exports = { run };
