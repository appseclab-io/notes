const https = require('node:https');

// An HTTPS server that accepts one key exchange group. The group is written in the options.
function run({ key, cert }) {
  return https.createServer({ key, cert, ecdhCurve: 'SecP256r1MLKEM768' }, (request, response) => response.end('ok'));
}

module.exports = { run };
