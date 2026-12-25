const crypto = require('node:crypto');

async function run() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const input = b64({ alg: 'EdDSA', typ: 'JWT' }) + '.' + b64({ sub: 'lab', iat: 0 });
  const signature = crypto.sign(null, Buffer.from(input), privateKey);
  const token = input + '.' + signature.toString('base64url');
  return { sign: [publicKey, Buffer.from(input), Buffer.from(token.split('.')[2], 'base64url'), null] };
}

module.exports = { run };
