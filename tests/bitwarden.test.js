// "Sync from Bitwarden": reading Bitwarden exports (plain, password
// protected, CSV) and applying a newer export to an existing vault.
//
// The password-protected fixtures below are built by an encryptor written
// from Bitwarden's published format, not by Bitwarden itself, so they prove
// the decryptor matches that description; a real Bitwarden export is still
// the final check.

import { test, afterEach, after } from "node:test";
import assert from "node:assert/strict";
import { readBitwardenExport, detectAndImportFile, bitwardenItemToEntry } from "../src/lib/importer.js";
import { bitwardenExportKind, decryptBitwardenExport } from "../src/lib/bitwarden-export.js";
import { applyBitwardenSync, fingerprint } from "../src/lib/bitwarden-sync.js";
import { newEntry, createVaultFile, sealVault } from "../src/lib/vault.js";
import { exportRawKey } from "../src/lib/crypto.js";
import { loadServiceWorker, reset, uninstall } from "./helpers/chrome-mock.js";

// ---- fixture encryptor (Bitwarden password-protected export format) -------

const utf8 = (s) => new TextEncoder().encode(s);
const b64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)));

async function hkdf32(prk, info) {
  const k = await crypto.subtle.importKey("raw", prk, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, new Uint8Array([...utf8(info), 1])));
}

async function encString(plain, encKey, macKey) {
  const iv = crypto.getRandomValues(new Uint8Array(16));
  const aes = await crypto.subtle.importKey("raw", encKey, { name: "AES-CBC" }, false, ["encrypt"]);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-CBC", iv }, aes, utf8(plain)));
  const hk = await crypto.subtle.importKey("raw", macKey, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = await crypto.subtle.sign("HMAC", hk, new Uint8Array([...iv, ...ct]));
  return `2.${b64(iv)}|${b64(ct)}|${b64(mac)}`;
}

async function passwordProtectedExport(inner, password, { iterations = 5000, kdfType = 0 } = {}) {
  const salt = b64(crypto.getRandomValues(new Uint8Array(16)));
  const base = await crypto.subtle.importKey("raw", utf8(password), "PBKDF2", false, ["deriveBits"]);
  const master = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "PBKDF2", salt: utf8(salt), iterations, hash: "SHA-256" }, base, 256)
  );
  const encKey = await hkdf32(master, "enc");
  const macKey = await hkdf32(master, "mac");
  return {
    encrypted: true,
    passwordProtected: true,
    salt,
    kdfType,
    kdfIterations: iterations,
    kdfMemory: null,
    kdfParallelism: null,
    encKeyValidation_DO_NOT_EDIT: await encString(crypto.randomUUID(), encKey, macKey),
    data: await encString(JSON.stringify(inner), encKey, macKey),
  };
}

const bwLogin = (id, name, uri, username, password, extra = {}) => ({
  id,
  type: 1,
  name,
  login: { username, password, uris: [{ uri }], totp: null },
  notes: null,
  ...extra,
});

const plainExport = (items) => ({ encrypted: false, folders: [], items });

// ---- export kinds and decryption ------------------------------------------

test("recognises the three Bitwarden JSON export kinds", () => {
  assert.equal(bitwardenExportKind(plainExport([])), "plain");
  assert.equal(bitwardenExportKind({ encrypted: true, passwordProtected: true }), "password");
  assert.equal(bitwardenExportKind({ encrypted: true, encKeyValidation_DO_NOT_EDIT: "x", items: [] }), "account");
  assert.equal(bitwardenExportKind({ entries: [] }), null);
  assert.equal(bitwardenExportKind([]), null);
});

test("opens a password-protected export with the right password", async () => {
  const inner = plainExport([bwLogin("bw-1", "GitHub", "https://github.com", "alice", "s3cret")]);
  const file = await passwordProtectedExport(inner, "export pw");
  const opened = await decryptBitwardenExport(file, "export pw");
  assert.deepEqual(opened, inner);
  const { entries, hasIds } = await readBitwardenExport(JSON.stringify(file), "export pw");
  assert.equal(hasIds, true);
  assert.equal(entries[0].password, "s3cret");
  assert.deepEqual(entries[0].source, { app: "bitwarden", id: "bw-1" });
});

test("a wrong export password is reported as such", async () => {
  const file = await passwordProtectedExport(plainExport([]), "export pw");
  await assert.rejects(readBitwardenExport(JSON.stringify(file), "nope"), /Wrong export password/);
  await assert.rejects(readBitwardenExport(JSON.stringify(file), ""), /Enter the password/);
});

test("a tampered export fails instead of importing garbage", async () => {
  const file = await passwordProtectedExport(plainExport([bwLogin("a", "A", "a.com", "u", "p")]), "pw");
  const [head, ct, mac] = file.data.split("|");
  const flipped = ct.slice(0, 5) + (ct[5] === "A" ? "B" : "A") + ct.slice(6);
  file.data = [head, flipped, mac].join("|");
  await assert.rejects(readBitwardenExport(JSON.stringify(file), "pw"), /damaged/);
});

test("Argon2id and account-restricted exports get clear messages", async () => {
  const argon = await passwordProtectedExport(plainExport([]), "pw");
  argon.kdfType = 1;
  await assert.rejects(readBitwardenExport(JSON.stringify(argon), "pw"), /Argon2id/);
  const account = { encrypted: true, encKeyValidation_DO_NOT_EDIT: "2.a|b|c", data: "2.a|b|c" };
  await assert.rejects(readBitwardenExport(JSON.stringify(account)), /account restricted/);
});

test("absurd KDF settings in a file are refused before any work", async () => {
  const file = await passwordProtectedExport(plainExport([]), "pw");
  for (const kdfIterations of [10, 1e12, 5000.5, "5000"]) {
    await assert.rejects(decryptBitwardenExport({ ...file, kdfIterations }, "pw"), /invalid key-derivation/);
  }
});

test("the generic importer points password-protected exports at the sync option", async () => {
  const file = await passwordProtectedExport(plainExport([]), "pw");
  assert.throws(() => detectAndImportFile(JSON.stringify(file)), /Sync from Bitwarden/);
});

test("non-Bitwarden files are refused by the sync reader", async () => {
  await assert.rejects(readBitwardenExport("name,url,username,password\nA,a.com,u,p\n"), /isn't a Bitwarden export/);
  await assert.rejects(readBitwardenExport(JSON.stringify({ entries: [] })), /isn't a Bitwarden export/);
});

test("reads a Bitwarden CSV export, without ids", async () => {
  const csv =
    "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n" +
    ",1,login,GitHub,,,0,https://github.com,alice,pw,\n" +
    ",,note,Wifi,router pw,,0,,,,\n";
  const { entries, hasIds } = await readBitwardenExport(csv);
  assert.equal(hasIds, false);
  assert.equal(entries.length, 2);
  assert.equal(entries[0].favorite, true);
  assert.deepEqual(entries[0].source, { app: "bitwarden", id: null });
  assert.equal(entries[1].type, "note");
});

// ---- item mapping ---------------------------------------------------------

test("maps every Bitwarden item type", () => {
  const login = bitwardenItemToEntry(bwLogin("1", "L", "https://l.com", "u", "p"));
  assert.equal(login.type, "login");
  const note = bitwardenItemToEntry({ id: "2", type: 2, name: "N", notes: "hello" });
  assert.equal(note.type, "note");
  assert.equal(note.notes, "hello");
  const card = bitwardenItemToEntry({ id: "3", type: 3, name: "C", card: { number: "4111", code: "123" } });
  assert.equal(card.type, "card");
  assert.equal(card.card.cvv, "123");
  const ident = bitwardenItemToEntry({ id: "4", type: 4, name: "Me", identity: { firstName: "Ann", email: "a@x.io" } });
  assert.equal(ident.type, "note");
  assert.match(ident.notes, /Name: Ann/);
  assert.match(ident.notes, /Email: a@x\.io/);
  const ssh = bitwardenItemToEntry({ id: "5", type: 5, name: "Key", sshKey: { publicKey: "ssh-ed25519 AAA" } });
  assert.equal(ssh.type, "note");
  assert.match(ssh.notes, /Public key: ssh-ed25519 AAA/);
});

test("custom fields are kept in the notes", () => {
  const e = bitwardenItemToEntry(
    bwLogin("1", "L", "l.com", "u", "p", { notes: "n", fields: [{ name: "PIN", value: "1234", type: 1 }] })
  );
  assert.equal(e.notes, "n\n\nCustom fields:\nPIN: 1234");
});

// ---- applying a sync ------------------------------------------------------

async function firstSync(items) {
  const data = { entries: [] };
  const incoming = items.map(bitwardenItemToEntry);
  await applyBitwardenSync(data, incoming, { hasIds: true });
  return data;
}
const sync = (data, items, opts = {}) =>
  applyBitwardenSync(data, items.map(bitwardenItemToEntry), { hasIds: true, ...opts });
const byName = (data, name) => data.entries.find((e) => e.name === name);

test("first sync adds everything and links it to Bitwarden", async () => {
  const data = await firstSync([bwLogin("a", "A", "https://a.com", "u", "p1")]);
  assert.equal(data.entries.length, 1);
  const e = data.entries[0];
  assert.equal(e.source.id, "a");
  assert.equal(e.source.fingerprint, await fingerprint(e));
  assert.notEqual(e.id, "a", "the Bitwarden id is not used as the DrivePass id");
});

test("a password changed in Bitwarden is updated, old one kept in history", async () => {
  const data = await firstSync([bwLogin("a", "A", "https://a.com", "u", "p1")]);
  const id = data.entries[0].id;
  const s = await sync(data, [bwLogin("a", "A renamed", "https://a.com", "u", "p2")]);
  assert.equal(s.updated, 1);
  const e = data.entries[0];
  assert.equal(e.id, id, "same entry, updated in place");
  assert.equal(e.password, "p2");
  assert.equal(e.name, "A renamed");
  assert.equal(e.history[0].password, "p1");
});

test("re-syncing the same export changes nothing", async () => {
  const items = [bwLogin("a", "A", "https://a.com", "u", "p1")];
  const data = await firstSync(items);
  const before = JSON.stringify(data);
  const s = await sync(data, items);
  assert.equal(s.unchanged, 1);
  assert.equal(s.added + s.updated, 0);
  assert.equal(JSON.stringify(data), before);
});

test("an edit made in DrivePass survives when Bitwarden didn't change", async () => {
  const items = [bwLogin("a", "A", "https://a.com", "u", "p1")];
  const data = await firstSync(items);
  data.entries[0].password = "changed-in-drivepass";
  const s = await sync(data, items);
  assert.equal(s.keptLocal, 1);
  assert.equal(data.entries[0].password, "changed-in-drivepass");
});

test("changed in both apps is a conflict and DrivePass's version is kept", async () => {
  const data = await firstSync([bwLogin("a", "A", "https://a.com", "u", "p1")]);
  data.entries[0].password = "drivepass-edit";
  const s = await sync(data, [bwLogin("a", "A", "https://a.com", "u", "bitwarden-edit")]);
  assert.deepEqual(s.conflicts, ["A"]);
  assert.equal(data.entries[0].password, "drivepass-edit");
});

test("entries from an older plain import are matched by site and username and updated", async () => {
  const data = { entries: [newEntry({ name: "A", url: "https://www.a.com/login", username: "u", password: "old" })] };
  const s = await sync(data, [bwLogin("a", "A", "https://a.com", "u", "new")]);
  assert.equal(s.updated, 1);
  assert.equal(data.entries.length, 1);
  assert.equal(data.entries[0].password, "new");
  assert.equal(data.entries[0].source.id, "a");
});

test("two accounts on one site stay two entries", async () => {
  const data = await firstSync([
    bwLogin("a", "Work", "https://a.com", "work@x", "p1"),
    bwLogin("b", "Home", "https://a.com", "home@x", "p2"),
  ]);
  const s = await sync(data, [
    bwLogin("a", "Work", "https://a.com", "work@x", "p1b"),
    bwLogin("b", "Home", "https://a.com", "home@x", "p2"),
  ]);
  assert.equal(s.updated, 1);
  assert.equal(byName(data, "Work").password, "p1b");
  assert.equal(byName(data, "Home").password, "p2");
});

test("removeMissing trashes items deleted in Bitwarden, but never edited ones", async () => {
  const data = await firstSync([
    bwLogin("a", "Keep", "https://a.com", "u", "p"),
    bwLogin("b", "Gone", "https://b.com", "u", "p"),
    bwLogin("c", "Edited", "https://c.com", "u", "p"),
  ]);
  data.entries.push(newEntry({ name: "Mine", url: "m.com", username: "u", password: "p" }));
  byName(data, "Edited").notes = "my note";
  const s = await sync(data, [bwLogin("a", "Keep", "https://a.com", "u", "p")], { removeMissing: true });
  assert.equal(s.trashed, 1);
  assert.ok(byName(data, "Gone").deletedAt);
  assert.deepEqual(s.keptDeleted, ["Edited"]);
  assert.equal(byName(data, "Edited").deletedAt, null);
  assert.equal(byName(data, "Mine").deletedAt, null, "entries not from Bitwarden are never touched");
});

test("without removeMissing, or for CSV, nothing is trashed", async () => {
  const data = await firstSync([bwLogin("a", "A", "https://a.com", "u", "p"), bwLogin("b", "B", "https://b.com", "u", "p")]);
  assert.equal((await sync(data, [bwLogin("a", "A", "https://a.com", "u", "p")])).trashed, 0);
  const s = await applyBitwardenSync(data, [bitwardenItemToEntry(bwLogin(null, "A", "https://a.com", "u", "p"))], {
    hasIds: false,
    removeMissing: true,
  });
  assert.equal(s.trashed, 0);
  assert.ok(data.entries.every((e) => !e.deletedAt));
});

test("CSV re-sync updates by site and username", async () => {
  const header = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n";
  const first = await readBitwardenExport(header + ",,login,A,,,0,https://a.com,u,p1,\n");
  const data = { entries: [] };
  await applyBitwardenSync(data, first.entries, { hasIds: false });
  const second = await readBitwardenExport(header + ",,login,A,,,0,https://a.com,u,p2,\n");
  const s = await applyBitwardenSync(data, second.entries, { hasIds: false });
  assert.equal(s.updated, 1);
  assert.equal(data.entries.length, 1);
  assert.equal(data.entries[0].password, "p2");
});

test("a duplicated item in the file is applied once", async () => {
  const item = bwLogin("a", "A", "https://a.com", "u", "p");
  const data = await firstSync([item, item]);
  assert.equal(data.entries.length, 1);
});

// ---- through the service worker -------------------------------------------

const BASE = await createVaultFile("master pw");
const BASE_RAW_KEY = await exportRawKey(BASE.key);
afterEach(reset);
after(uninstall);

test("BITWARDEN_SYNC applies the export, persists it, and records the last sync", async () => {
  const cache_file = await sealVault(BASE.key, { entries: [] }, BASE.file);
  const env = await loadServiceWorker({ local: { cache_file }, session: { sess_rawKey: BASE_RAW_KEY } });
  const entries = [bitwardenItemToEntry(bwLogin("a", "A", "https://a.com", "u", "p"))];
  const res = await env.send({ type: "BITWARDEN_SYNC", entries, hasIds: true });
  assert.equal(res.ok, true, res.error);
  assert.equal(res.added, 1);
  assert.notEqual(env.local.cache_file.ciphertext, cache_file.ciphertext, "vault re-sealed");
  assert.equal(env.local.bitwarden_last_sync.added, 1);
  const { entries: stored } = await env.send({ type: "GET_ENTRIES" });
  assert.equal(stored[0].source.id, "a");
});

test("BITWARDEN_SYNC refuses while locked", async () => {
  const cache_file = await sealVault(BASE.key, { entries: [] }, BASE.file);
  const env = await loadServiceWorker({ local: { cache_file } });
  const res = await env.send({ type: "BITWARDEN_SYNC", entries: [{ name: "x" }], hasIds: true });
  assert.deepEqual(res, { ok: false, error: "Vault is locked." });
});

test("a plain import of a Bitwarden export records fingerprints for later syncs", async () => {
  const cache_file = await sealVault(BASE.key, { entries: [] }, BASE.file);
  const env = await loadServiceWorker({ local: { cache_file }, session: { sess_rawKey: BASE_RAW_KEY } });
  const entries = [bitwardenItemToEntry(bwLogin("a", "A", "https://a.com", "u", "p"))];
  await env.send({ type: "IMPORT_ENTRIES", entries });
  const { entries: stored } = await env.send({ type: "GET_ENTRIES" });
  assert.equal(stored[0].source.fingerprint, await fingerprint(stored[0]));
});
