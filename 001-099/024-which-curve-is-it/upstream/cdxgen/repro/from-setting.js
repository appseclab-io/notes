const crypto = require('node:crypto');
const settings = require('./settings.json');
function kexName() { return 'x25519'; }
crypto.generateKeyPairSync(kexName());
crypto.generateKeyPairSync(settings.sig);
crypto.generateKeyPairSync('ec', { namedCurve: settings.curve });
