// Runs every case of uses/ once and checks its result with code of our own, so that
// each of the 31 is known to do what cases.json says before a scanner reads it.
// A signature made by a case is verified here, a ciphertext is opened here, a key
// pair is measured here, and each TLS server gets a handshake from here.
//
// usage: node run-uses.js      (after make-fixtures.js; it opens no connection
//                               other than to servers it starts on 127.0.0.1)
const crypto = require('node:crypto');
const fs = require('node:fs');
const https = require('node:https');
const path = require('node:path');
const tls = require('node:tls');

const uses = path.join(__dirname, 'uses');
const fixtures = path.join(uses, 'fixtures');
const cases = JSON.parse(fs.readFileSync(path.join(__dirname, 'cases.json'), 'utf8'));
const use = (id) => require(path.join(uses, cases.find((entry) => entry.id === id).file));
const fixture = (name) => path.join(fixtures, name);
const read = (name) => fs.readFileSync(fixture(name));

const privatePem = read('signing.key').toString();
const publicPem = read('signing.pub').toString();
const privateKey = crypto.createPrivateKey(privatePem);
const publicKey = crypto.createPublicKey(publicPem);
const pkcs8 = privateKey.export({ type: 'pkcs8', format: 'der' });
const spki = publicKey.export({ type: 'spki', format: 'der' });
const certificatePem = read('server.crt');

const PSS = { padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 };
const OAEP = { padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' };
const message = Buffer.from('lab 017');
const other = Buffer.from('another message');
const bitsOf = (key) => key.asymmetricKeyDetails.modulusLength;
const decode = (part) => Buffer.from(part, 'base64url');
const encode = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');

const pkcs1 = (data, signature) => crypto.verify('sha256', data, publicKey, signature);
const pss = (data, signature) => crypto.verify('sha256', data, { key: publicKey, ...PSS }, signature);
const open = (sealed, options = OAEP) => crypto.privateDecrypt({ key: privateKey, ...options }, sealed);
const opens = (sealed, options) => {
  try {
    return open(sealed, options).equals(message);
  } catch {
    return false;
  }
};

function token(parts) {
  const [header, payload, signature] = parts.split('.');
  return { header: JSON.parse(decode(header)), signed: Buffer.from(`${header}.${payload}`), signature: decode(signature) };
}

// A key pair is measured, then used once each way it can be used
function measure(keys) {
  const { privateKey: secret, publicKey: shown } = keys;
  const type = secret.asymmetricKeyType;
  const signature = crypto.sign('sha256', message, secret);
  let ok = crypto.verify('sha256', message, shown, signature);
  let can = 'signs';
  if (type === 'rsa') {
    ok = ok && crypto.privateDecrypt(secret, crypto.publicEncrypt(shown, message)).equals(message);
    can = 'signs and decrypts';
  }
  return { ok, bits: bitsOf(secret), shows: `a key pair of type ${type} that ${can}` };
}

function handshake(port, options = {}) {
  return new Promise((resolve) => {
    const socket = tls.connect({ host: '127.0.0.1', port, servername: 'localhost', ca: certificatePem, ...options }, () => {
      const certificate = socket.getPeerX509Certificate();
      const result = {
        protocol: socket.getProtocol(),
        suite: socket.getCipher().standardName,
        ephemeral: JSON.stringify(socket.getEphemeralKeyInfo()),
        bits: bitsOf(certificate.publicKey),
        certificate: `${certificate.publicKey.asymmetricKeyType} ${bitsOf(certificate.publicKey)}`,
      };
      socket.end();
      resolve(result);
    });
    socket.on('error', (error) => resolve({ refused: error.code || error.message }));
  });
}

const told = (result) =>
  result.refused
    ? `refused (${result.refused})`
    : `${result.protocol}, ${result.suite}, ephemeral key ${result.ephemeral}, certificate key ${result.certificate}`;
// In a suite named TLS_RSA_WITH_… the client encrypts the session's secret to the certificate's key
const carried = (result) => (result.suite || '').startsWith('TLS_RSA_WITH_');
const RSA_ONLY = { maxVersion: 'TLSv1.2', ciphers: 'AES256-GCM-SHA384' };
const close = (server) => new Promise((resolve) => server.close(resolve));

const checks = {
  '01': () => ({ ok: pkcs1(message, use('01').signInvoice(privateKey, message)), shows: 'verifies as PKCS #1 v1.5 with SHA-256' }),
  '02': () => {
    const signature = use('02').signRelease(privateKey, message);
    return { ok: pss(message, signature) && !pkcs1(message, signature), shows: 'verifies as PSS with SHA-256, and not as PKCS #1 v1.5' };
  },
  '03': () => {
    const { invoiceIsSigned } = use('03');
    const signature = crypto.sign('sha256', message, privateKey);
    return { ok: invoiceIsSigned(publicKey, message, signature) && !invoiceIsSigned(publicKey, other, signature), shows: 'accepts our PKCS #1 v1.5 signature, refuses it on another message' };
  },
  '04': () => {
    const { releaseIsSigned } = use('04');
    const signature = crypto.sign('sha256', message, privateKey);
    return { ok: releaseIsSigned(publicKey, message, signature) && !releaseIsSigned(publicKey, other, signature), shows: 'accepts our PKCS #1 v1.5 signature, refuses it on another message' };
  },
  '05': () => {
    const { header, signed, signature } = token(use('05').issueToken(privatePem, 'ana'));
    return { ok: header.alg === 'RS256' && pkcs1(signed, signature), shows: `header alg ${header.alg}, verifies as PKCS #1 v1.5 with SHA-256` };
  },
  '06': () => {
    const { header, signed, signature } = token(use('06').issueApiToken(privatePem, 'billing'));
    return { ok: header.alg === 'PS256' && pss(signed, signature) && !pkcs1(signed, signature), shows: `header alg ${header.alg}, verifies as PSS with SHA-256` };
  },
  '07': () => {
    const { readToken } = use('07');
    const signed = `${encode({ alg: 'RS256', typ: 'JWT' })}.${encode({ sub: 'ana' })}`;
    const ours = `${signed}.${crypto.sign('sha256', Buffer.from(signed), privateKey).toString('base64url')}`;
    const shared = `${encode({ alg: 'HS256', typ: 'JWT' })}.${encode({ sub: 'ana' })}`;
    const forged = `${shared}.${crypto.createHmac('sha256', publicPem).update(shared).digest('base64url')}`;
    let refused = false;
    try {
      readToken(publicPem, forged);
    } catch {
      refused = true;
    }
    return { ok: readToken(publicPem, ours).sub === 'ana' && refused, shows: 'accepts our RS256 token, refuses an HS256 one' };
  },
  '08': async () => ({ ok: pkcs1(message, Buffer.from(await use('08').signDocument(pkcs8, message))), shows: 'verifies as PKCS #1 v1.5 with SHA-256' }),
  '09': async () => {
    const { documentIsSigned } = use('09');
    const signature = crypto.sign('sha256', message, { key: privateKey, ...PSS });
    return { ok: (await documentIsSigned(spki, message, signature)) && !(await documentIsSigned(spki, other, signature)), shows: 'accepts our PSS signature, refuses it on another message' };
  },
  '10': () => ({ ok: pkcs1(message, use('10').signManifest(privatePem, message.toString())), shows: 'verifies as PKCS #1 v1.5 with SHA-256' }),
  '11': () => {
    const certificate = new crypto.X509Certificate(certificatePem);
    return { ok: use('11').issuedBy(certificatePem, certificatePem), bits: bitsOf(certificate.publicKey), shows: `the certificate's signature verifies with its own key (it is self-signed); signature algorithm ${certificate.signatureAlgorithm ?? 'not shown by this Node.js'}` };
  },
  '12': () => ({ ok: opens(use('12').sealForPartner(publicKey, message)), shows: 'opens as OAEP with SHA-256' }),
  '13': () => ({ ok: use('13').openFromPartner(privateKey, crypto.publicEncrypt({ key: publicKey, ...OAEP }, message)).equals(message), shows: 'opens what we sealed as OAEP with SHA-256' }),
  '14': () => {
    const sealed = use('14').sealQuick(publicKey, message);
    const sha1 = { padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha1' };
    return { ok: opens(sealed, sha1) && !opens(sealed), shows: 'opens as OAEP with SHA-1, and not as OAEP with SHA-256' };
  },
  '15': () => {
    const sealed = use('15').sealLegacy(publicKey, message);
    return { ok: opens(sealed, { padding: crypto.constants.RSA_PKCS1_PADDING }) && !opens(sealed), shows: 'opens as PKCS #1 v1.5, and not as OAEP' };
  },
  '16': () => {
    const envelope = use('16').sealDocument(publicKey, message);
    const key = open(envelope.wrappedKey);
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, envelope.iv);
    decipher.setAuthTag(envelope.tag);
    const document = Buffer.concat([decipher.update(envelope.body), decipher.final()]);
    return { ok: key.length === 32 && document.equals(message), shows: 'the wrapped key opens as OAEP with SHA-256, is 32 bytes and decrypts the document' };
  },
  '17': async () => ({ ok: opens(Buffer.from(await use('17').sealForBrowser(spki, message))), shows: 'opens as OAEP with SHA-256' }),
  '18': async () => {
    const { dataKey, wrapped } = await use('18').wrapDataKey(spki);
    const raw = Buffer.from(await crypto.subtle.exportKey('raw', dataKey));
    return { ok: raw.length === 32 && open(Buffer.from(wrapped)).equals(raw), shows: 'the wrapped key opens as OAEP with SHA-256 and is the AES key, 32 bytes' };
  },
  '19': async () => {
    const [header, wrapped, iv, body, tag] = (await use('19').encryptClaims(publicKey, { sub: 'ana' })).split('.');
    const fields = JSON.parse(decode(header));
    const key = open(decode(wrapped));
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, decode(iv));
    decipher.setAAD(Buffer.from(header));
    decipher.setAuthTag(decode(tag));
    const claims = JSON.parse(Buffer.concat([decipher.update(decode(body)), decipher.final()]));
    return { ok: fields.alg === 'RSA-OAEP-256' && claims.sub === 'ana', shows: `header alg ${fields.alg}, enc ${fields.enc}; the content key opens as OAEP with SHA-256 and decrypts the claims` };
  },
  '20': () => measure(use('20').newSigningKeys()),
  '21': () => measure(use('21').newDeviceKeys()),
  '22': async () => measure(await use('22').newRootKeys()),
  '23': () => measure(use('23').newEncryptionKeys()),
  '24': () => {
    process.env.RSA_KEY_BITS = '3072';
    const result = measure(use('24').newServiceKeys());
    return { ...result, shows: `${result.shows}; RSA_KEY_BITS was 3072` };
  },
  '25': () => measure(use('25').newPssKeys()),
  '26': async () => {
    const keys = await use('26').newBrowserKeys();
    const sealed = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, keys.publicKey, message);
    const opened = Buffer.from(await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, keys.privateKey, sealed));
    return { ok: opened.equals(message), bits: keys.publicKey.algorithm.modulusLength, shows: `a key pair for ${keys.publicKey.algorithm.name} that encrypts and decrypts` };
  },
  '27': () => {
    const key = use('27').loadServiceKey(fixture('service.key'));
    return { ok: key.type === 'private' && key.asymmetricKeyType === 'rsa', bits: bitsOf(key), shows: `a ${key.type} key of type ${key.asymmetricKeyType}` };
  },
  '28': () => {
    const key = use('28').partnerKey(JSON.parse(read('partner-jwks.json')), 'partner-2026');
    return { ok: key.type === 'public' && key.asymmetricKeyType === 'rsa', bits: bitsOf(key), shows: `a ${key.type} key of type ${key.asymmetricKeyType}` };
  },
  '29': async () => {
    const server = await use('29').startServer(fixture('server.key'), fixture('server.crt'));
    const { port } = server.address();
    const modern = await handshake(port);
    const old = await handshake(port, RSA_ONLY);
    await close(server);
    return {
      ok: !modern.refused && !carried(modern),
      bits: modern.bits,
      shows: `our client with its defaults: ${told(modern)}`,
      also: `the same server, a client that offers only TLS 1.2 with AES256-GCM-SHA384: ${told(old)}`,
    };
  },
  '30': async () => {
    const server = await use('30').startLegacyServer(fixture('server.key'), fixture('server.crt'));
    const result = await handshake(server.address().port);
    await close(server);
    return { ok: carried(result), bits: result.bits, shows: `our client with its defaults: ${told(result)}` };
  },
  '31': async () => {
    const { fetchStatus } = use('31');
    const options = { key: read('server.key'), cert: certificatePem };
    const answer = (request, response) => response.end('ok');
    const seen = [];
    const servers = [https.createServer(options, answer), https.createServer({ ...options, ...RSA_ONLY }, answer)];
    const statuses = [];
    for (const server of servers) {
      server.on('secureConnection', (socket) => seen.push(`${socket.getProtocol()} ${socket.getCipher().standardName}`));
      await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
      statuses.push(await fetchStatus(`https://localhost:${server.address().port}/`, certificatePem));
      server.closeAllConnections();
      await close(server);
    }
    return {
      ok: statuses.every((status) => status === 200) && seen.length === 2,
      bits: bitsOf(new crypto.X509Certificate(certificatePem).publicKey),
      shows: `the same client code, two servers: ${seen.join(' and ')}`,
    };
  },
};

async function main() {
  console.log(`Node.js ${process.version}, OpenSSL ${process.versions.openssl}`);
  console.log(['case', 'file', 'ran', 'bits', 'as cases.json', 'what the run shows'].join('\t'));
  let failed = 0;
  let differ = 0;
  const notes = [];
  for (const entry of cases) {
    let result;
    try {
      result = await checks[entry.id]();
    } catch (error) {
      result = { ok: false, shows: `threw ${error.code || error.message}` };
    }
    const bits = result.bits ?? bitsOf(privateKey);
    if (!result.ok) failed += 1;
    if (bits !== entry.bits) differ += 1;
    console.log([entry.id, entry.file, result.ok ? 'yes' : 'NO', bits, bits === entry.bits ? 'yes' : 'NO', result.shows].join('\t'));
    if (result.also) notes.push(`${entry.id}: ${result.also}`);
  }
  console.log(`${cases.length} cases, ${cases.length - failed} ran as cases.json says, ${failed} failed; key size different from cases.json in ${differ}`);
  for (const note of notes) console.log(note);
  process.exitCode = failed || differ ? 1 : 0;
}

main();
