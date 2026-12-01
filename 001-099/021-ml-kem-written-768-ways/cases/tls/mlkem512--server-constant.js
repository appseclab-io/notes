const tls = require('node:tls');

// A TLS server that accepts one key exchange group. The group is in a constant of the file.
const KEY_EXCHANGE = 'MLKEM512';

function run({ key, cert }) {
  return tls.createServer({ key, cert, ecdhCurve: KEY_EXCHANGE });
}

module.exports = { run };
