const crypto = require('node:crypto');

async function run() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const input = b64({ alg: 'ES384', typ: 'JWT' }) + '.' + b64({ sub: 'lab', iat: 0 });
  const signature = crypto.sign('sha384', Buffer.from(input), { key: privateKey, dsaEncoding: 'ieee-p1363' });
  const token = input + '.' + signature.toString('base64url');
  return { sign: [publicKey, Buffer.from(input), Buffer.from(token.split('.')[2], 'base64url'), { hash: 'sha384', dsaEncoding: 'ieee-p1363' }] };
}

module.exports = { run };
