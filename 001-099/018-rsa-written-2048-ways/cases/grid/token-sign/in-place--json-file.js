const settings = require('./settings.json');

// Sign a token with RS256, through jsonwebtoken. No name for the module: the require call used in place. The name from a JSON file of the project.
function run({ privateKeyPem }) {
  return require('jsonwebtoken').sign({ sub: 'user-1' }, privateKeyPem, { algorithm: settings.tokenAlgorithm });
}

module.exports = { run };
