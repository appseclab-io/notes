const fs = require('node:fs');

// Used by case 08. No cryptography is called here: the file only reads the key.
module.exports = { privateKey: fs.readFileSync('/etc/app/ecdh.key') };
