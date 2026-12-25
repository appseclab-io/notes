const crypto = require('node:crypto');
const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
crypto.sign('sha256', Buffer.from('release'), privateKey);
