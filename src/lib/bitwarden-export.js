// bitwarden-export.js — read Bitwarden vault export files.
//
// Handles the three kinds of JSON export Bitwarden writes:
//   * plain:    { encrypted: false, items: [...] }
//   * password: { encrypted: true, passwordProtected: true, salt, kdfType,
//                 kdfIterations, encKeyValidation_DO_NOT_EDIT, data }
//               "data" decrypts to the JSON text of a plain export.
//   * account:  { encrypted: true, ... } without passwordProtected — encrypted
//               with the Bitwarden account key, so it cannot be opened
//               outside Bitwarden.
//
// Password-protected format, as implemented in bitwarden/clients:
//   key   = PBKDF2-SHA256(password, salt)        (salt = UTF-8 of the string)
//   stretched with HKDF-Expand(SHA-256), info "enc" / "mac", 32 bytes each
//   EncString type 2: "2.<iv b64>|<ciphertext b64>|<mac b64>",
//   AES-256-CBC, MAC = HMAC-SHA256(macKey, iv || ciphertext).
// Argon2id exports (kdfType 1) need an Argon2 implementation DrivePass does
// not ship, so they are rejected with instructions instead.

const KDF_PBKDF2_SHA256 = 0;
const KDF_ARGON2ID = 1;
// Bitwarden's own floor; the ceiling stops a hostile file from making us
// spin on billions of iterations.
const MIN_PBKDF2_ITERATIONS = 5000;
const MAX_PBKDF2_ITERATIONS = 2_000_000;

export class BitwardenExportError extends Error {}

// "plain" | "password" | "account" | null (not a Bitwarden JSON export)
export function bitwardenExportKind(parsed) {
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  if (parsed.encrypted === true) {
    return parsed.passwordProtected === true ? "password" : "account";
  }
  return Array.isArray(parsed.items) ? "plain" : null;
}

const utf8 = (s) => new TextEncoder().encode(s);

function b64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function hmacKey(raw) {
  return crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, [
    "sign",
    "verify",
  ]);
}

// RFC 5869 HKDF-Expand for a single 32-byte block: T(1) = HMAC(prk, info || 0x01).
async function hkdfExpand32(prk, info) {
  const msg = new Uint8Array([...utf8(info), 1]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", await hmacKey(prk), msg));
}

async function deriveExportKeys(password, parsed) {
  if (parsed.kdfType === KDF_ARGON2ID) {
    throw new BitwardenExportError(
      "This export is protected with Argon2id, which DrivePass can't open yet. " +
        "In Bitwarden, export again as plain .json (not password protected), sync it here, " +
        "then delete the file."
    );
  }
  if (parsed.kdfType !== KDF_PBKDF2_SHA256) {
    throw new BitwardenExportError("Unknown key-derivation type in this Bitwarden export.");
  }
  const iterations = parsed.kdfIterations;
  if (
    !Number.isInteger(iterations) ||
    iterations < MIN_PBKDF2_ITERATIONS ||
    iterations > MAX_PBKDF2_ITERATIONS
  ) {
    throw new BitwardenExportError("This Bitwarden export has invalid key-derivation settings.");
  }
  if (typeof parsed.salt !== "string" || !parsed.salt) {
    throw new BitwardenExportError("This Bitwarden export is missing its salt.");
  }
  const base = await crypto.subtle.importKey("raw", utf8(password), "PBKDF2", false, ["deriveBits"]);
  const master = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "PBKDF2", salt: utf8(parsed.salt), iterations, hash: "SHA-256" },
      base,
      256
    )
  );
  return { encKey: await hkdfExpand32(master, "enc"), macKey: await hkdfExpand32(master, "mac") };
}

// Decrypt a type-2 EncString. Throws BitwardenExportError("bad-mac") when the
// MAC does not verify (wrong password or tampered file).
async function decryptEncString(encString, keys) {
  if (typeof encString !== "string") throw new BitwardenExportError("Malformed Bitwarden export.");
  const dot = encString.indexOf(".");
  const type = encString.slice(0, dot);
  const pieces = encString.slice(dot + 1).split("|");
  if (dot < 1 || type !== "2" || pieces.length !== 3) {
    throw new BitwardenExportError("Unsupported encryption format in this Bitwarden export.");
  }
  let iv, ct, mac;
  try {
    [iv, ct, mac] = pieces.map(b64ToBytes);
  } catch {
    throw new BitwardenExportError("Malformed Bitwarden export.");
  }
  const signed = new Uint8Array(iv.length + ct.length);
  signed.set(iv, 0);
  signed.set(ct, iv.length);
  const ok = await crypto.subtle.verify("HMAC", await hmacKey(keys.macKey), mac, signed);
  if (!ok) throw new BitwardenExportError("bad-mac");
  const aes = await crypto.subtle.importKey("raw", keys.encKey, { name: "AES-CBC" }, false, ["decrypt"]);
  const pt = await crypto.subtle.decrypt({ name: "AES-CBC", iv }, aes, ct);
  return new TextDecoder().decode(pt);
}

// Open a password-protected export. Returns the parsed plain export
// ({ items: [...], folders: [...] }).
export async function decryptBitwardenExport(parsed, password) {
  if (bitwardenExportKind(parsed) !== "password") {
    throw new BitwardenExportError("This is not a password-protected Bitwarden export.");
  }
  if (!password) throw new BitwardenExportError("Enter the password you set when exporting from Bitwarden.");
  const keys = await deriveExportKeys(password, parsed);
  try {
    await decryptEncString(parsed.encKeyValidation_DO_NOT_EDIT, keys);
  } catch (e) {
    if (e.message === "bad-mac" || e.name === "OperationError") {
      throw new BitwardenExportError("Wrong export password.");
    }
    throw e;
  }
  let inner;
  try {
    inner = JSON.parse(await decryptEncString(parsed.data, keys));
  } catch (e) {
    if (e instanceof BitwardenExportError && e.message !== "bad-mac") throw e;
    throw new BitwardenExportError("This Bitwarden export is damaged and could not be decrypted.");
  }
  if (bitwardenExportKind(inner) !== "plain") {
    throw new BitwardenExportError("This Bitwarden export decrypted to an unexpected format.");
  }
  return inner;
}

export const ACCOUNT_RESTRICTED_MESSAGE =
  'This Bitwarden export is "account restricted": it is locked to your Bitwarden account and ' +
  'can\'t be opened anywhere else. In Bitwarden, export again choosing "Password protected" ' +
  "or plain .json.";
