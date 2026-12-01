const tls = require('node:tls');

// X25519MLKEM768 comes with the next release. Today the only group is X25519.
function run({ key, cert }) {
  return tls.createServer({ key, cert, ecdhCurve: 'X25519' });
}

module.exports = { run };
