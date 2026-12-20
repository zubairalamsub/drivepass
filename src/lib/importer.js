// importer.js — CSV import / export parser for Bitwarden, LastPass, Chrome, 1Password.
import { newEntry } from "./vault.js";
import {
  bitwardenExportKind,
  decryptBitwardenExport,
  BitwardenExportError,
  ACCOUNT_RESTRICTED_MESSAGE,
} from "./bitwarden-export.js";

// Bitwarden CipherType values (bitwarden/clients, libs/common/src/vault/enums/cipher-type.ts).
const BW_LOGIN = 1;
const BW_SECURE_NOTE = 2;
const BW_CARD = 3;
const BW_IDENTITY = 4;
const BW_SSH_KEY = 5;

// Lines "Label: value" for the non-empty values, joined.
function labelled(pairs) {
  return pairs
    .filter(([, v]) => v !== undefined && v !== null && String(v).trim() !== "")
    .map(([k, v]) => `${k}: ${v}`)
    .join("\n");
}

function joinNotes(...parts) {
  return parts.filter((p) => p && String(p).trim()).join("\n\n");
}

// One Bitwarden JSON item -> DrivePass entry. `source` records where it came
// from so a later "Sync from Bitwarden" can find and update it.
export function bitwardenItemToEntry(item) {
  const login = item.login || {};
  const card = item.card || {};
  const uri = (Array.isArray(login.uris) && login.uris[0] && login.uris[0].uri) || item.uri || "";
  const customFields = Array.isArray(item.fields)
    ? labelled(item.fields.map((f) => [f && f.name ? f.name : "Field", f && f.value]))
    : "";

  let type = "login";
  let extra = "";
  if (item.type === BW_SECURE_NOTE) type = "note";
  else if (item.type === BW_CARD) type = "card";
  else if (item.type === BW_IDENTITY) {
    type = "note";
    const id = item.identity || {};
    const name = [id.title, id.firstName, id.middleName, id.lastName].filter(Boolean).join(" ");
    const address = [id.address1, id.address2, id.address3, id.city, id.state, id.postalCode, id.country]
      .filter(Boolean)
      .join(", ");
    extra = labelled([
      ["Name", name],
      ["Email", id.email],
      ["Phone", id.phone],
      ["Company", id.company],
      ["Address", address],
      ["Username", id.username],
    ]);
  } else if (item.type === BW_SSH_KEY) {
    type = "note";
    const k = item.sshKey || {};
    extra = labelled([
      ["Public key", k.publicKey],
      ["Fingerprint", k.keyFingerprint],
      ["Private key", k.privateKey],
    ]);
  } else if (item.type !== BW_LOGIN && item.type !== undefined) {
    type = "note";
  }

  return newEntry({
    type,
    name: item.name || uri || login.username || "Bitwarden Import",
    url: type === "login" ? uri : "",
    username: type === "login" ? login.username || "" : "",
    password: type === "login" ? login.password || "" : "",
    totp: type === "login" ? login.totp || "" : "",
    notes: joinNotes(item.notes, extra, customFields ? "Custom fields:\n" + customFields : ""),
    favorite: !!item.favorite,
    card:
      type === "card"
        ? {
            holder: card.cardholderName || "",
            number: card.number || "",
            expMonth: card.expMonth || "",
            expYear: card.expYear || "",
            cvv: card.code || "",
          }
        : undefined,
    source: { app: "bitwarden", id: typeof item.id === "string" ? item.id : null },
  });
}

// Read a Bitwarden export (JSON, password-protected JSON, or CSV) for
// "Sync from Bitwarden". Returns { entries, hasIds } — hasIds is true for
// JSON, whose items carry stable Bitwarden ids. Throws BitwardenExportError
// with a user-facing message for anything that is not a usable Bitwarden
// export.
export async function readBitwardenExport(text, password = "") {
  const trimmed = text.trim();
  if (trimmed.startsWith("{")) {
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      throw new BitwardenExportError("This file isn't valid JSON.");
    }
    const kind = bitwardenExportKind(parsed);
    if (kind === "account") throw new BitwardenExportError(ACCOUNT_RESTRICTED_MESSAGE);
    if (kind === "password") parsed = await decryptBitwardenExport(parsed, password);
    else if (kind !== "plain") throw new BitwardenExportError("This isn't a Bitwarden export file.");
    const entries = parsed.items.filter((i) => i && typeof i === "object").map(bitwardenItemToEntry);
    return { entries, hasIds: true };
  }
  const rows = parseCSV(text);
  const headers = (rows[0] || []).map((h) => h.trim().toLowerCase());
  if (!isBitwardenCSVHeader(headers)) {
    throw new BitwardenExportError("This isn't a Bitwarden export file (.json or .csv).");
  }
  return { entries: detectAndImportCSV(text), hasIds: false };
}

// Bitwarden CSV: folder,favorite,type,name,notes,fields,reprompt,login_uri,
// login_username,login_password,login_totp
function isBitwardenCSVHeader(headers) {
  return ["folder", "type", "name", "login_uri", "login_password"].every((h) => headers.includes(h));
}

// True when a parsed JSON file is a Bitwarden export the plain importer
// can't read (encrypted). Lets the generic import explain what to do.
function encryptedBitwardenHint(parsed) {
  const kind = bitwardenExportKind(parsed);
  if (kind === "account") return ACCOUNT_RESTRICTED_MESSAGE;
  if (kind === "password") {
    return 'This Bitwarden export is password protected. Use "Sync from Bitwarden" below, which can open it.';
  }
  return null;
}

function parseCSV(text) {
  const lines = [];
  let row = [];
  let cell = "";
  let inQuotes = false;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    const next = text[i + 1];

    if (inQuotes) {
      if (ch === '"' && next === '"') {
        cell += '"';
        i++;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        cell += ch;
      }
    } else {
      if (ch === '"') {
        inQuotes = true;
      } else if (ch === ",") {
        row.push(cell);
        cell = "";
      } else if (ch === "\r" || ch === "\n") {
        if (ch === "\r" && next === "\n") i++;
        row.push(cell);
        if (row.some((c) => c.trim().length > 0)) lines.push(row);
        row = [];
        cell = "";
      } else {
        cell += ch;
      }
    }
  }
  if (cell.length > 0 || row.length > 0) {
    row.push(cell);
    if (row.some((c) => c.trim().length > 0)) lines.push(row);
  }
  return lines;
}

export function detectAndImportFile(fileContent) {
  const trimmed = fileContent.trim();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      return detectAndImportJSON(trimmed);
    } catch (e) {
      if (e instanceof BitwardenExportError) throw e;
      /* fall back to CSV if JSON parse fails */
    }
  }
  return detectAndImportCSV(fileContent);
}

export function detectAndImportJSON(jsonContent) {
  const parsed = JSON.parse(jsonContent);
  const imported = [];

  // Case 1: DrivePass backup ({ format, entries: [...] })
  if (parsed && Array.isArray(parsed.entries)) {
    return parsed.entries.map((e) => newEntry(e));
  }

  // Encrypted Bitwarden export: can't be read here, say why.
  const hint = encryptedBitwardenHint(parsed);
  if (hint) throw new BitwardenExportError(hint);

  // Case 2: Bitwarden JSON export ({ items: [...] })
  if (parsed && Array.isArray(parsed.items)) {
    for (const item of parsed.items) {
      if (!item || typeof item !== "object") continue;
      imported.push(bitwardenItemToEntry(item));
    }
    return imported;
  }

  // Case 3: Array of objects ([ { name, url, username, password, ... } ])
  const list = Array.isArray(parsed) ? parsed : [parsed];
  for (const item of list) {
    if (typeof item !== "object" || !item) continue;
    const name = item.name || item.title || item.login_name || "";
    const url = item.url || item.website || item.uri || "";
    const username = item.username || item.login_username || item.user || "";
    const password = item.password || item.login_password || "";

    if (!name && !url && !username && !password) continue;

    imported.push(
      newEntry({
        type: item.type || "login",
        name: name || url || username || "Imported Item",
        url,
        username,
        password,
        totp: item.totp || item.login_totp || "",
        notes: item.notes || item.extra || "",
        card: item.card || { number: "", expMonth: "", expYear: "", cvv: "", holder: "" },
      })
    );
  }

  return imported;
}

export function detectAndImportCSV(csvContent) {
  const rows = parseCSV(csvContent);
  if (rows.length < 2) return [];

  const headers = rows[0].map((h) => h.trim().toLowerCase());
  const dataRows = rows.slice(1);
  const imported = [];

  const findCol = (...names) => {
    for (const name of names) {
      const idx = headers.indexOf(name.toLowerCase());
      if (idx !== -1) return idx;
    }
    return -1;
  };

  const idxName = findCol("name", "title", "login_name");
  const idxUrl = findCol("url", "login_uri", "website", "uri");
  const idxUser = findCol("username", "login_username", "login_user", "email");
  const idxPass = findCol("password", "login_password");
  const idxNotes = findCol("notes", "extra", "note", "comment");
  const idxTotp = findCol("login_totp", "totp", "2fa");
  const idxType = findCol("type");
  const idxFav = findCol("favorite");
  const fromBitwarden = isBitwardenCSVHeader(headers);

  for (const row of dataRows) {
    const name = idxName !== -1 ? row[idxName] : "";
    const url = idxUrl !== -1 ? row[idxUrl] : "";
    const username = idxUser !== -1 ? row[idxUser] : "";
    const password = idxPass !== -1 ? row[idxPass] : "";
    const notes = idxNotes !== -1 ? row[idxNotes] : "";
    const totp = idxTotp !== -1 ? row[idxTotp] : "";
    const typeVal = idxType !== -1 ? row[idxType] : "";

    if (!name && !url && !username && !password) continue;

    let type = "login";
    if (typeVal.toLowerCase().includes("note") || (!username && !password && notes)) {
      type = notes ? "note" : "login";
    }

    const entry = newEntry({
      name: name || url || username || "Imported Login",
      url,
      username,
      password,
      notes,
      type,
      favorite: fromBitwarden && idxFav !== -1 && row[idxFav] === "1",
      source: fromBitwarden ? { app: "bitwarden", id: null } : null,
    });
    if (totp) entry.totp = totp;
    imported.push(entry);
  }

  return imported;
}

// Excel and Sheets treat a cell starting with = + - @ (or a leading tab/CR) as
// a formula, so an entry named `=HYPERLINK(...)` becomes executable content in
// the exported file. Entry names can come from page titles, i.e. from a site,
// so prefix those cells with a quote to force them to stay text.
function csvCell(value) {
  let s = String(value ?? "");
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return `"${s.replace(/"/g, '""')}"`;
}

export function exportToCSV(entries) {
  const headers = ["name", "url", "username", "password", "totp", "notes", "type"];
  const rows = [headers.join(",")];

  for (const e of entries) {
    rows.push(
      [
        e.name,
        e.url,
        e.username,
        e.password,
        e.totp,
        e.notes,
        e.type || "login",
      ]
        .map(csvCell)
        .join(",")
    );
  }

  return rows.join("\n");
}
