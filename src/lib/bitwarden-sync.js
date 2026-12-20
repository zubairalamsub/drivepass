// bitwarden-sync.js — apply a newer Bitwarden export to the vault.
//
// One-way: Bitwarden -> DrivePass. Nothing is ever written to Bitwarden.
//
// Each entry that came from Bitwarden carries
//   source = { app: "bitwarden", id, fingerprint }
// where `fingerprint` is a hash of the entry's synced fields as they were at
// the last import/sync. Comparing fingerprints tells us who changed what:
//
//   incoming == current                -> unchanged
//   incoming == base, current != base  -> only DrivePass changed: keep it
//   current  == base (or no base)      -> only Bitwarden changed: update
//   all three differ                   -> both changed: conflict, keep DrivePass
//
// Updates keep the replaced password in the entry's history, like any edit.

import { newEntry, liveEntries } from "./vault.js";

const SYNCED_FIELDS = ["type", "name", "url", "username", "password", "totp", "notes"];
const HISTORY_LIMIT = 10;

export async function fingerprint(e) {
  const card = e.card || {};
  const canon = JSON.stringify([
    ...SYNCED_FIELDS.map((f) => String(e[f] ?? "")),
    ...["holder", "number", "expMonth", "expYear", "cvv"].map((f) => String(card[f] ?? "")),
  ]);
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canon));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function hostOf(url) {
  if (!url) return "";
  try {
    return new URL(url.includes("://") ? url : "https://" + url).hostname.replace(/^www\./, "").toLowerCase();
  } catch {
    return String(url).toLowerCase();
  }
}

// Key used to pair entries when there is no Bitwarden id (CSV exports, or
// entries added to DrivePass by hand / by an older import).
function naturalKey(e) {
  if ((e.type || "login") === "login") return `login|${hostOf(e.url)}|${e.username || ""}`;
  return `${e.type}|${(e.name || "").trim().toLowerCase()}`;
}

const isFromBitwarden = (e) => e.source && e.source.app === "bitwarden";

// Mutates `data` (the decrypted vault). Returns a summary:
//   { added, updated, unchanged, keptLocal, conflicts: [names], trashed,
//     keptDeleted: [names] }
// Options:
//   removeMissing — move Bitwarden-sourced entries that are no longer in the
//                   export to Trash. Only honoured when `hasIds` (JSON), since
//                   CSV rows can't be told apart reliably.
export async function applyBitwardenSync(data, incoming, { hasIds = false, removeMissing = false, now = Date.now() } = {}) {
  const summary = { added: 0, updated: 0, unchanged: 0, keptLocal: 0, conflicts: [], trashed: 0, keptDeleted: [] };
  const live = liveEntries(data);
  const claimed = new Set();
  const byBwId = new Map();
  const byKey = new Map();
  for (const e of live) {
    if (isFromBitwarden(e) && e.source.id) byBwId.set(e.source.id, e);
  }
  // Prefer entries already linked to Bitwarden, then any entry, for key matches.
  for (const e of [...live.filter(isFromBitwarden), ...live.filter((x) => !isFromBitwarden(x))]) {
    const k = naturalKey(e);
    if (!byKey.has(k)) byKey.set(k, []);
    byKey.get(k).push(e);
  }

  const seenIds = new Set();
  for (const raw of incoming) {
    const inc = newEntry({ ...raw, id: undefined });
    const bwId = inc.source && inc.source.id ? inc.source.id : null;
    if (bwId) {
      if (seenIds.has(bwId)) continue; // duplicate item in the file
      seenIds.add(bwId);
    }

    let match = bwId ? byBwId.get(bwId) : undefined;
    if (match && claimed.has(match.id)) match = undefined;
    if (!match) {
      // An entry linked to a different Bitwarden id is a different item.
      match = (byKey.get(naturalKey(inc)) || []).find(
        (e) => !claimed.has(e.id) && !(bwId && isFromBitwarden(e) && e.source.id && e.source.id !== bwId)
      );
    }

    const fpInc = await fingerprint(inc);
    const source = { app: "bitwarden", id: bwId, fingerprint: fpInc };

    if (!match) {
      data.entries.push(newEntry({ ...inc, source, createdAt: now }));
      summary.added++;
      continue;
    }
    claimed.add(match.id);

    const fpCur = await fingerprint(match);
    const fpBase = isFromBitwarden(match) ? match.source.fingerprint : undefined;

    if (fpInc === fpCur) {
      summary.unchanged++;
      if (!fpBase || fpBase !== fpInc || match.source.id !== bwId) {
        match.source = source; // link it for next time
        match.updatedAt = now;
      }
      continue;
    }
    if (fpBase && fpInc === fpBase) {
      summary.keptLocal++; // only DrivePass changed it
      continue;
    }
    if (fpBase && fpCur !== fpBase) {
      summary.conflicts.push(match.name || match.url || "(unnamed)");
      continue; // both changed: keep DrivePass's version
    }

    // Only Bitwarden changed it (or it was never synced before): update.
    const history = Array.isArray(match.history) ? [...match.history] : [];
    if (match.password && match.password !== inc.password) {
      history.unshift({ password: match.password, updatedAt: match.updatedAt || now });
    }
    for (const f of SYNCED_FIELDS) match[f] = inc[f];
    match.card = { ...inc.card };
    match.history = history.slice(0, HISTORY_LIMIT);
    match.source = source;
    match.updatedAt = now;
    summary.updated++;
  }

  if (hasIds && removeMissing) {
    for (const e of live) {
      if (!isFromBitwarden(e) || !e.source.id || seenIds.has(e.source.id) || claimed.has(e.id)) continue;
      if (e.source.fingerprint && (await fingerprint(e)) !== e.source.fingerprint) {
        summary.keptDeleted.push(e.name || e.url || "(unnamed)"); // edited here since: keep
        continue;
      }
      e.deletedAt = now;
      e.updatedAt = now;
      summary.trashed++;
    }
  }
  return summary;
}
