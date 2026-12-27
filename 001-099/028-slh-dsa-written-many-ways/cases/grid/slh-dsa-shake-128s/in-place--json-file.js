const settings = require('./settings.json');

// Make an SLH-DSA key pair. No name for the module: the require call used in place. The name from a JSON file of the project.
function run() {
  return require('node:crypto').generateKeyPairSync(settings.signature);
}

module.exports = { run };
