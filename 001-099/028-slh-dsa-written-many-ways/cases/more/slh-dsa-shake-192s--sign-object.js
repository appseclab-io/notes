const crypto = require('node:crypto');

// Make an SLH-DSA key pair; sign with the key object of the pair, read back from PEM.
function run({ data }) {
  const pair = crypto.generateKeyPairSync('slh-dsa-shake-192s', { publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
  const privateKey = crypto.createPrivateKey(pair.privateKey);
  const publicKey = crypto.createPublicKey(pair.publicKey);
  return { publicKey, privateKey, signature: crypto.sign(undefined, data, privateKey) };
}

module.exports = { run };
