// Make an ML-KEM key pair. No name for the module: the require call used in place. The name as the standard writes it, turned to lower case in the call.
function run() {
  return require('node:crypto').generateKeyPairSync('ML-KEM-1024'.toLowerCase());
}

module.exports = { run };
