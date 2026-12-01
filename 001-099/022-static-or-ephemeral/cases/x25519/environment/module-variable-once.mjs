async function agree(key, peer) {
  return crypto.subtle.deriveBits({ name: 'X25519', public: peer }, key, 256);
}

let current;

async function setUp() {
  current = await crypto.subtle.importKey('pkcs8', Buffer.from(process.env.AGREEMENT_KEY, 'base64'), { name: 'X25519' }, true, ['deriveBits']);
}

async function send(peer) {
  return agree(current, peer);
}

export async function main(messages) {
  await setUp();
  for (const peer of messages) {
    await send(peer);
  }
}
