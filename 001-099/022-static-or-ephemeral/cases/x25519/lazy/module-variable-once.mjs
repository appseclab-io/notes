let pending;

async function lazyKey() {
  pending ??= crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  return (await pending).privateKey;
}

async function agree(key, peer) {
  return crypto.subtle.deriveBits({ name: 'X25519', public: peer }, key, 256);
}

let current;

async function setUp() {
  current = await lazyKey();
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
