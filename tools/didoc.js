"use strict";
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { b58, jcs, sha, pick, publicMultibase } = require("./lib");

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const HASH_FIELDS = [
  "@context", "id", "controller", "recordEndpoint", "service", "verificationMethod",
  "assertionMethod", "capabilityInvocation", "created", "updated",
  "currentVersionHash", "previousVersionHash", "proof",
];
const PURPOSE = "capabilityInvocation";

const h = (s) => crypto.createHash("sha256").update(s, "utf8").digest();
const readJson = (f) => JSON.parse(fs.readFileSync(f, "utf8"));
const fail = (m) => { console.error("ERROR " + m); process.exit(1); };

function db58(s) {
  let n = 0n;
  for (const c of s) {
    const i = B58.indexOf(c);
    if (i < 0) throw new Error("invalid base58 character");
    n = n * 58n + BigInt(i);
  }
  let hex = n.toString(16);
  if (hex.length % 2) hex = "0" + hex;
  const body = n === 0n ? Buffer.alloc(0) : Buffer.from(hex, "hex");
  let zeros = 0;
  for (const c of s) { if (c === "1") zeros++; else break; }
  return Buffer.concat([Buffer.alloc(zeros), body]);
}
function keyFromMultibase(mb) {
  if (typeof mb !== "string" || !mb.startsWith("z")) throw new Error("not multibase base58btc");
  const raw = db58(mb.slice(1));
  if (raw.length !== 34 || raw[0] !== 0xed || raw[1] !== 0x01) throw new Error("not an Ed25519 multikey");
  return crypto.createPublicKey({
    key: { kty: "OKP", crv: "Ed25519", x: raw.subarray(2).toString("base64url") },
    format: "jwk",
  });
}

// eddsa-jcs-2022: proof configuration (with the @context of the document) and unsecured document
function signingInput(doc, proof) {
  const { proof: _ignored, ...unsecured } = doc;
  const cfg = pick(proof, ["type", "cryptosuite", "created", "verificationMethod", "proofPurpose"]);
  if (doc["@context"] !== undefined) cfg["@context"] = doc["@context"];
  return Buffer.concat([h(jcs(cfg)), h(jcs(unsecured))]);
}

// Looks up the verification method in the DID document of the signer (same folder as the DID document)
function findSigner(vmUrl, dir) {
  const parts = vmUrl.split("#")[0].split(":");
  const file = path.join(dir, `${parts[3]}.json`);
  if (!fs.existsSync(file)) fail(`DID document of the signer not found: ${file}`);
  const signerDoc = readJson(file);
  const vm = (signerDoc.verificationMethod || []).find((v) => v.id === vmUrl);
  if (!vm) fail(`verification method ${vmUrl} not found in ${file}`);
  if (vm.type !== "Multikey") fail(`verification method ${vmUrl} is not of type Multikey`);
  const listed = (signerDoc[PURPOSE] || []).some((x) => (typeof x === "string" ? x : x && x.id) === vmUrl);
  if (!listed) console.log(`WARN  ${vmUrl} is not listed in ${PURPOSE} of ${path.basename(file)}`);
  return vm;
}

const versionHash = (doc) => sha(pick(doc, HASH_FIELDS));

function warnExtraFields(doc) {
  const extra = Object.keys(doc).filter((k) => !HASH_FIELDS.includes(k));
  if (extra.length) console.log(`WARN  fields not covered by the versionHash: ${extra.join(", ")}`);
}

const args = process.argv.slice(2);

if (args[0] === "--verify") {
  const didFile = args[1];
  if (!didFile) fail("Usage: node didoc.js --verify <did.json>");
  const doc = readJson(didFile);
  if (!Array.isArray(doc.proof) || doc.proof.length === 0) fail("no proof");
  const dir = path.dirname(path.resolve(didFile));
  for (const pr of doc.proof) {
    if (pr.type !== "DataIntegrityProof" || pr.cryptosuite !== "eddsa-jcs-2022" || pr.proofPurpose !== PURPOSE) {
      fail(`unsupported proof (type, cryptosuite or purpose): ${pr.type}, ${pr.cryptosuite}, ${pr.proofPurpose}`);
    }
    const vm = findSigner(pr.verificationMethod, dir);
    let ok = false;
    try {
      ok = crypto.verify(null, signingInput(doc, pr), keyFromMultibase(vm.publicKeyMultibase), db58(pr.proofValue.slice(1)));
    } catch (e) { fail("proof check failed: " + e.message); }
    if (!ok) fail("signature is invalid");
  }
  warnExtraFields(doc);
  console.log("proof valid");
  console.log("versionHash:", versionHash(doc));
  process.exit(0);
}

const [didFile, keyFile, verificationMethod, recordFile] = args;
if (!didFile || !keyFile || !verificationMethod) {
  console.error("Usage: node didoc.js <did.json> <private.pem> <verificationMethod DID URL> [<record.json>]");
  console.error("       node didoc.js --verify <did.json>");
  process.exit(1);
}

const doc = readJson(didFile);
if (recordFile) {
  const rec = readJson(recordFile);
  if (doc.id !== rec.did) fail(`id of the DID document is ${doc.id}, the record is ${rec.did}`);
  doc.currentVersionHash = rec.payload[rec.payload.length - 1].versionHash;
}

const privateKey = crypto.createPrivateKey(fs.readFileSync(keyFile));
const publicKey = crypto.createPublicKey(privateKey);
const vm = findSigner(verificationMethod, path.dirname(path.resolve(didFile)));
if (publicMultibase(publicKey) !== vm.publicKeyMultibase) {
  fail(`the private key does not match publicKeyMultibase of ${verificationMethod}. Stop and do not push.`);
}

delete doc.proof;
const proof = {
  type: "DataIntegrityProof",
  cryptosuite: "eddsa-jcs-2022",
  created: doc.updated,
  verificationMethod,
  proofPurpose: PURPOSE,
};
const data = signingInput(doc, proof);
const signature = crypto.sign(null, data, privateKey);
if (!crypto.verify(null, data, publicKey, signature)) fail("self-check failed");
doc.proof = [{ ...proof, proofValue: "z" + b58(signature) }];

fs.writeFileSync(didFile, JSON.stringify(doc, null, 2) + "\n");
warnExtraFields(doc);
console.log("publicKeyMultibase:  ", publicMultibase(publicKey));
console.log("proofValue:          ", doc.proof[0].proofValue);
console.log("currentVersionHash:  ", doc.currentVersionHash || "(none)");
console.log("versionHash (DID doc):", versionHash(doc));
