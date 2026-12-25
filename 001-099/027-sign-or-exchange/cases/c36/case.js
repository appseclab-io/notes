const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const read = (f) => fs.readFileSync(path.join(__dirname, f));
const tls = require('node:tls');
async function run() {
  const server = tls.createServer({ key: read('f4.key'), cert: read('f4.crt'), ecdhCurve: 'prime256v1', minVersion: 'TLSv1.3' }, (s) => s.end());
  await new Promise((ok) => server.listen(0, '127.0.0.1', ok));
  const socket = tls.connect({ port: server.address().port, host: '127.0.0.1', rejectUnauthorized: false, ecdhCurve: 'prime256v1' });
  await new Promise((ok, fail) => { socket.once('secureConnect', ok); socket.once('error', fail); });
  const result = { tls: [socket.getEphemeralKeyInfo(), new crypto.X509Certificate(socket.getPeerCertificate(true).raw).publicKey] };
  socket.destroy();
  server.close();
  return result;
}

module.exports = { run };
