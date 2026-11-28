const crypto = require('node:crypto');

// 10. A private key fetched from a key service when the function runs
async function agree(peerPublicKey) {
  const response = await fetch('https://keys.internal.example/v1/ecdh');
  const privateKey = Buffer.from(await response.arrayBuffer());
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.setPrivateKey(privateKey);
  return ecdh.computeSecret(peerPublicKey);
}

module.exports = { agree };
