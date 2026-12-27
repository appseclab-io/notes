// Make an SLH-DSA key pair. No name for the module: the require call used in place. The name as the standard writes it, turned to lower case in the call.
function run() {
  return require('node:crypto').generateKeyPairSync('SLH-DSA-SHAKE-128f'.toLowerCase());
}

module.exports = { run };
