let pending;

function lazyKey() {
  if (!pending) {
    pending = crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  }
  return pending;
}

async function seal(key, message) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, message);
}

export async function main(messages) {
  for (const message of messages) {
    await seal(await lazyKey(), message);
  }
}
