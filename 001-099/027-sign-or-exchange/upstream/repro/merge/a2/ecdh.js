const crypto = require('node:crypto');
const a = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const b = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
crypto.diffieHellman({ privateKey: a.privateKey, publicKey: b.publicKey });
