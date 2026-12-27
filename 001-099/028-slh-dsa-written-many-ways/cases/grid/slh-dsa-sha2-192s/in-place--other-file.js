const settings = require('./settings.js');

// Make an SLH-DSA key pair. No name for the module: the require call used in place. The name from another module of the project.
function run() {
  return require('node:crypto').generateKeyPairSync(settings.signature);
}

module.exports = { run };
