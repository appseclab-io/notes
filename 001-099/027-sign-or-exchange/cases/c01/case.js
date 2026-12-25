const crypto = require('node:crypto');

async function run() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const data = Buffer.from('release 1.0');
  const signature = crypto.sign('sha256', data, privateKey);
  return { sign: [publicKey, data, signature, 'sha256'] };
}

module.exports = { run };
