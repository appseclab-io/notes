const settings = require('./settings.js');

// Make an ML-KEM key pair. No name for the module: the require call used in place. The name from another module of the project.
function run() {
  return require('node:crypto').generateKeyPairSync(settings.kem);
}

module.exports = { run };
