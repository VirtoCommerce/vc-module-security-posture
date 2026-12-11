// Builds the local example feed in rules/feeds/virto-public from the packs and advisories in this folder.
// Usage: node rules/tools/build-feed.mjs <path-to-dev-private-key.pem>
// The layout follows the TUF roles (root, targets, snapshot, timestamp). Each metadata file is signed as raw
// bytes with ECDSA P-256 / SHA-256 into a detached <file>.sig (base64 DER), so .NET can verify it with
// ECDsa.VerifyData(..., DSASignatureFormat.Rfc3279DerSequence) and no JSON canonicalization.
import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const rules = join(dirname(fileURLToPath(import.meta.url)), "..");
const feed = join(rules, "feeds", "virto-public");
const keyPath = process.argv[2];
if (!keyPath) {
  console.error("Pass the path of the dev private key (PEM).");
  process.exit(1);
}
const privateKey = createPrivateKey(readFileSync(keyPath));
const publicPem = createPublicKey(privateKey).export({ type: "spki", format: "pem" });
const keyId = createHash("sha256").update(publicPem).digest("hex").slice(0, 16);

const now = new Date();
const days = (n) => new Date(now.getTime() + n * 86400000).toISOString().replace(/\.\d+Z$/, "Z");
const sha256 = (path) => createHash("sha256").update(readFileSync(path)).digest("hex");

function write(name, signed) {
  const path = join(feed, name);
  const bytes = Buffer.from(JSON.stringify({ signed }, null, 2) + "\n");
  writeFileSync(path, bytes);
  writeFileSync(path + ".sig", sign("sha256", bytes, privateKey).toString("base64") + "\n");
  return path;
}

mkdirSync(join(feed, "targets"), { recursive: true });
const targets = {
  "packs/vc-best-practices.yaml": join(rules, "packs", "vc-best-practices.yaml"),
  "advisories/VCSA-2026-EXAMPLE-0001.json": join(rules, "advisories", "osv", "VCSA-2026-EXAMPLE-0001.json"),
};
const targetEntries = {};
for (const [name, source] of Object.entries(targets)) {
  const out = join(feed, "targets", name);
  mkdirSync(dirname(out), { recursive: true });
  copyFileSync(source, out);
  targetEntries[name] = { length: readFileSync(out).length, hashes: { sha256: sha256(out) } };
}

write("root.json", {
  _type: "root",
  version: 1,
  expires: days(365),
  keys: { [keyId]: { keytype: "ecdsa", scheme: "ecdsa-sha2-nistp256", keyval: { public: publicPem } } },
  roles: {
    root: { keyids: [keyId], threshold: 1 },
    targets: { keyids: [keyId], threshold: 1 },
    snapshot: { keyids: [keyId], threshold: 1 },
    timestamp: { keyids: [keyId], threshold: 1 },
  },
  $comment: "DEV KEY ONLY. Production feeds use separate offline root and online timestamp keys.",
});
const targetsPath = write("targets.json", { _type: "targets", version: 1, expires: days(90), targets: targetEntries });
const snapshotPath = write("snapshot.json", {
  _type: "snapshot",
  version: 1,
  expires: days(7),
  meta: { "targets.json": { version: 1, hashes: { sha256: sha256(targetsPath) } } },
});
write("timestamp.json", {
  _type: "timestamp",
  version: 1,
  expires: days(1),
  meta: { "snapshot.json": { version: 1, hashes: { sha256: sha256(snapshotPath) } } },
});
console.log(`Feed written to ${feed} with key ${keyId}.`);
