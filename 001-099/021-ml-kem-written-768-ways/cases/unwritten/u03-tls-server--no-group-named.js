const tls = require('node:tls');

// A TLS server with the key exchange groups the runtime gives it.
function run({ key, cert }) {
  return tls.createServer({ key, cert });
}

module.exports = { run };
