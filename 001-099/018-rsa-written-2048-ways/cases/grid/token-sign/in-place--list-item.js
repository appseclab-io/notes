// Sign a token with RS256, through jsonwebtoken. No name for the module: the require call used in place. The name as the first item of a list.
const ALLOWED = ['RS256', 'PS256'];

function run({ privateKeyPem }) {
  return require('jsonwebtoken').sign({ sub: 'user-1' }, privateKeyPem, { algorithm: ALLOWED[0] });
}

module.exports = { run };
