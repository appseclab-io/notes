let pending;

function lazyKey() {
  pending ??= crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  return pending;
}

async function seal(key, message) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, message);
}

const keys = new Map();
let sent = 0;

async function keyFor(name) {
  if (!keys.has(name)) {
    keys.set(name, await lazyKey());
  }
  return keys.get(name);
}

export async function main(messages) {
  for (const message of messages) {
    sent += 1;
    await seal(await keyFor(`message-${sent}`), message);
  }
}
