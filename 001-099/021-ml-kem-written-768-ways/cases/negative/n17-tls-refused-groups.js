const tls = require('node:tls');

// The groups this server will not be started with.
const REFUSED_GROUPS = ['MLKEM512', 'MLKEM768', 'X25519MLKEM768'];

function run({ key, cert, requestedGroup }) {
  if (REFUSED_GROUPS.includes(requestedGroup)) throw new Error('refused');
  return tls.createServer({ key, cert, ecdhCurve: 'SecP384r1MLKEM1024' });
}

module.exports = { run };
