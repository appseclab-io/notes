const { privateKey: moduleKey } = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);

async function agree(key, peer) {
  return crypto.subtle.deriveBits({ name: 'X25519', public: peer }, key, 256);
}

let current;

async function setUp() {
  current = moduleKey;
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
