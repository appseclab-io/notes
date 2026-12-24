// What Node.js does with each case. stdin: the JSON of run-keys.py.
// argv[2]: the cases folder. stdout: one JSON line per case.
import { readFileSync, readdirSync } from "node:fs";
import crypto from "node:crypto";

const dir = process.argv[2];
const priv = JSON.parse(readFileSync(0, "utf8"));
const reader = `node-${process.version.slice(1).split(".")[0]}`;
const short = (e) => String(e?.code ? `${e.code}: ${e.message}` : e?.message ?? e).split("\n")[0].slice(0, 160);
const emit = (c, o) => console.log(JSON.stringify({ reader, case: c.id, ...o }));

for (const f of readdirSync(dir).filter((n) => n.endsWith(".json")).sort()) {
  const c = JSON.parse(readFileSync(`${dir}/${f}`, "utf8"));
  let key;
  try {
    key = crypto.createPublicKey({ key: Buffer.from(c.spki, "hex"), format: "der", type: "spki" });
  } catch (e) {
    emit(c, { load: "refused", error: short(e) });
    continue;
  }
  try {
    if (["X25519", "P-256", "P-384"].includes(c.family)) {
      const privateKey = crypto.createPrivateKey({ key: Buffer.from(priv[c.family].pkcs8, "base64"), format: "der", type: "pkcs8" });
      try {
        emit(c, { load: "ok", use: "secret", value: crypto.diffieHellman({ privateKey, publicKey: key }).toString("hex") });
      } catch (e) {
        emit(c, { load: "ok", use: "secret", value: null, error: short(e) });
      }
    } else if (["Ed25519", "ML-DSA-65"].includes(c.family)) {
      const ok = crypto.verify(null, Buffer.from(c.message, "hex"), key, Buffer.from(c.forged_signature, "hex"));
      emit(c, { load: "ok", use: "verify", value: ok });
    } else if (c.family === "ML-KEM-768") {
      if (!crypto.encapsulate) { emit(c, { load: "ok", use: "encaps", value: null, error: "no crypto.encapsulate in this Node.js" }); continue; }
      const { sharedKey, ciphertext } = crypto.encapsulate(key);
      emit(c, { load: "ok", use: "encaps", value: Buffer.from(sharedKey).toString("hex"), ciphertext: Buffer.from(ciphertext).toString("hex") });
    }
  } catch (e) {
    emit(c, { load: "ok", use: "error", error: short(e) });
  }
}
