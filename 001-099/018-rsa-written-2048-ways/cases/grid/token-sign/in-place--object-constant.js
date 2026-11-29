// Sign a token with RS256, through jsonwebtoken. No name for the module: the require call used in place. The object in a constant of the file.
const SIGN_OPTIONS = { algorithm: 'RS256' };

function run({ privateKeyPem }) {
  return require('jsonwebtoken').sign({ sub: 'user-1' }, privateKeyPem, SIGN_OPTIONS);
}

module.exports = { run };
