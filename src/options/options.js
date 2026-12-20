import { detectAndImportFile, exportToCSV, readBitwardenExport } from "../lib/importer.js";
import { bitwardenExportKind } from "../lib/bitwarden-export.js";
import { applyTheme } from "../lib/theme.js";

applyTheme();

const $ = (id) => document.getElementById(id);

const send = (type, payload = {}) =>
  new Promise((resolve) => {
    chrome.runtime.sendMessage({ type, ...payload }, (res) =>
      resolve(chrome.runtime.lastError ? { ok: false, error: chrome.runtime.lastError.message } : res)
    );
  });

function msg(el, text, cls = "") {
  el.textContent = text || "";
  el.className = "status " + cls;
}

async function withLoading(btn, asyncFn) {
  if (!btn) return;
  const original = btn.textContent;
  btn.disabled = true;
  btn.textContent = original + '…';
  try {
    await asyncFn();
  } finally {
    btn.disabled = false;
    btn.textContent = original;
  }
}

async function refresh() {
  const st = await send("STATUS");
  $("autolock").value = String(st.autoLockMinutes ?? 15);
  
  const savedTheme = (await chrome.storage.local.get("theme")).theme || "system";
  if ($("theme-select")) $("theme-select").value = savedTheme;

  if (st.connected) {
    // Built as nodes rather than interpolated into innerHTML — the email comes
    // from an API response, and this is the only place a value reached the DOM
    // as markup.
    const pill = document.createElement("span");
    pill.className = "pill";
    pill.textContent = st.email || "Google account";
    const state = $("drive-state");
    state.textContent = "Connected as ";
    state.appendChild(pill);
    $("connect-btn").hidden = true;
    $("sync-btn").hidden = false;
    $("disconnect-btn").hidden = false;
  } else {
    $("drive-state").textContent = "Not connected. Your vault is stored locally only.";
    $("connect-btn").hidden = false;
    $("sync-btn").hidden = true;
    $("disconnect-btn").hidden = true;
  }

  // PIN status
  if (st.hasPin) {
    $("pin-state").innerHTML = `Status: <span class="pill ok">PIN Enabled</span>`;
    $("remove-pin-btn").hidden = false;
  } else {
    $("pin-state").textContent = "Status: No PIN set.";
    $("remove-pin-btn").hidden = true;
  }

  if (!st.locked) {
    loadTrash();
  }
}

async function loadTrash() {
  const res = await send("GET_TRASH");
  const container = $("trash-list");
  container.innerHTML = "";
  if (!res.ok || !res.entries || !res.entries.length) {
    container.innerHTML = `<p class="muted">Trash is empty.</p>`;
    $("purge-all-btn").hidden = true;
    return;
  }
  $("purge-all-btn").hidden = false;
  for (const e of res.entries) {
    const div = document.createElement("div");
    div.style.cssText = "display:flex; justify-content:space-between; align-items:center; padding:6px 0; border-bottom:1px solid var(--border); font-size:13px;";
    const infoSpan = document.createElement("span");
    const strong = document.createElement("strong");
    strong.textContent = e.name || e.url || "Item";
    infoSpan.appendChild(strong);
    infoSpan.appendChild(document.createTextNode(` (${e.username || e.type || "login"})`));
    
    const btnsSpan = document.createElement("span");
    btnsSpan.innerHTML = `
        <button class="ghost small restore-btn" style="margin-top:0; padding:3px 8px;">Restore</button>
        <button class="danger small purge-btn" style="margin-top:0; padding:3px 8px;">Purge</button>
    `;
    
    div.appendChild(infoSpan);
    div.appendChild(btnsSpan);
    div.querySelector(".restore-btn").addEventListener("click", async () => {
      await send("RESTORE_ENTRY", { id: e.id });
      loadTrash();
    });
    div.querySelector(".purge-btn").addEventListener("click", async () => {
      await send("PURGE_ENTRY", { id: e.id });
      loadTrash();
    });
    container.appendChild(div);
  }
}

$("set-pin-btn")?.addEventListener("click", async () => {
  const pin = $("pin-input").value.trim();
  if (!pin || pin.length < 6) return msg($("pin-msg"), "Enter at least 6 digits for your PIN.", "err");
  if (!/^\d+$/.test(pin)) return msg($("pin-msg"), "PIN must be digits only.", "err");
  const res = await send("SETUP_PIN", { pin });
  if (!res.ok) return msg($("pin-msg"), res.error || "Failed to set PIN.", "err");
  $("pin-input").value = "";
  msg($("pin-msg"), "PIN enabled successfully!", "ok");
  refresh();
});

$("remove-pin-btn")?.addEventListener("click", async () => {
  const res = await send("REMOVE_PIN");
  if (!res.ok) return msg($("pin-msg"), res.error || "Failed.", "err");
  msg($("pin-msg"), "PIN removed.", "ok");
  refresh();
});

$("import-btn")?.addEventListener("click", () => {
  withLoading($("import-btn"), async () => {
    const fileInput = $("import-file");
    if (!fileInput.files || !fileInput.files[0]) return msg($("import-msg"), "Select a CSV or JSON file first.", "err");
    
    msg($("import-msg"), "Reading file…");
    const file = fileInput.files[0];
    const text = await file.text();
    
    try {
      const entries = detectAndImportFile(text);
      if (!entries.length) return msg($("import-msg"), "No valid entries found in file.", "err");
      const res = await send("IMPORT_ENTRIES", { entries });
      if (!res.ok) return msg($("import-msg"), res.error || "Import failed.", "err");
      const skippedNote = res.skipped ? ` (${res.skipped} duplicates skipped)` : '';
      // Check if Drive sync succeeded
      if (res.sync && res.sync.synced) {
        msg($("import-msg"), `Imported ${res.count} items — synced to Drive ✓${skippedNote}`, "ok");
      } else if (res.sync && res.sync.error) {
        msg($("import-msg"), `Imported ${res.count} items locally${skippedNote}. Drive sync failed: ${res.sync.error}. Try "Sync now".`, "err");
      } else {
        msg($("import-msg"), `Imported ${res.count} items${skippedNote}. Connect Drive to sync.`, "ok");
      }
      fileInput.value = "";
    } catch (e) {
      msg($("import-msg"), "Failed to parse file: " + e.message, "err");
    }
  });
});

$("export-csv-btn")?.addEventListener("click", async () => {
  const res = await send("GET_ENTRIES");
  if (!res.ok || !res.entries) return msg($("import-msg"), res.error || "Unlock vault first.", "err");
  const csv = exportToCSV(res.entries);
  downloadFile(csv, "drivepass-export.csv", "text/csv");
  msg($("import-msg"), "CSV exported successfully.", "ok");
});

$("export-json-btn")?.addEventListener("click", async () => {
  const local = await chrome.storage.local.get("cache_file");
  if (!local.cache_file) return msg($("import-msg"), "No vault found.", "err");
  const jsonStr = JSON.stringify(local.cache_file, null, 2);
  downloadFile(jsonStr, "drivepass-vault-backup.json", "application/json");
  msg($("import-msg"), "Encrypted JSON exported successfully.", "ok");
});

$('export-dec-json-btn')?.addEventListener('click', async () => {
  const res = await send('GET_ENTRIES');
  if (!res.ok || !res.entries) return msg($('import-msg'), res.error || 'Unlock vault first.', 'err');
  if (!confirm('This will export ALL your passwords in PLAINTEXT. Only use for migration. Continue?')) return;
  const exportData = {
    encrypted: false,
    format: 'drivepass-export-v1',
    exportedAt: new Date().toISOString(),
    items: res.entries.map(e => ({
      type: e.type || 'login',
      name: e.name, url: e.url, username: e.username, password: e.password,
      totp: e.totp, notes: e.notes, card: e.card, passkey: e.passkey,
      favorite: e.favorite, tags: e.tags,
    })),
  };
  downloadFile(JSON.stringify(exportData, null, 2), 'drivepass-export-decrypted.json', 'application/json');
  msg($('import-msg'), 'Decrypted JSON exported. Store it securely!', 'ok');
});

function downloadFile(content, fileName, contentType) {
  const blob = new Blob([content], { type: contentType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = fileName;
  a.click();
  URL.revokeObjectURL(url);
}

$("purge-all-btn")?.addEventListener("click", async () => {
  if (!confirm("Permanently delete all items in trash?")) return;
  await send("PURGE_ALL_TRASH");
  loadTrash();
});

$("connect-btn").addEventListener("click", () => {
  withLoading($("connect-btn"), async () => {
    msg($("drive-msg"), "Opening Google sign-in…");
    const res = await send("CONNECT_DRIVE");
    if (!res.ok && res.error) return msg($("drive-msg"), res.error, "err");
    const note =
      res.adopted === "remote"
        ? "Found an existing vault in Drive — unlock it from the popup with its master password."
        : res.adopted === "local"
        ? "Local vault uploaded to Drive."
        : "Connected.";
    msg($("drive-msg"), note, "ok");
    refresh();
  });
});

$("sync-btn").addEventListener("click", () => {
  withLoading($("sync-btn"), async () => {
    msg($("drive-msg"), "Syncing…");
    const res = await send("SYNC");
    if (!res.ok) return msg($("drive-msg"), res.error || "Sync failed.", "err");
    msg($("drive-msg"), `Synced. ${res.count} logins.`, "ok");
  });
});

$("disconnect-btn").addEventListener("click", async () => {
  const res = await send("DISCONNECT_DRIVE");
  if (!res.ok) return msg($("drive-msg"), res.error || "Failed.", "err");
  msg($("drive-msg"), "Disconnected. Vault remains available locally.", "ok");
  refresh();
});

$("security-btn").addEventListener("click", () =>
  chrome.tabs.create({ url: chrome.runtime.getURL("src/security/security.html") })
);

$("autolock").addEventListener("change", async (e) => {
  const minutes = parseInt(e.target.value, 10);
  const res = await send("SET_AUTOLOCK", { minutes });
  msg($("autolock-msg"), res.ok ? "Saved." : res.error, res.ok ? "ok" : "err");
});

$("change-btn").addEventListener("click", () => {
  withLoading($("change-btn"), async () => {
    const cur = $("cur-pw").value;
    const next = $("new-pw").value;
    const next2 = $("new-pw2").value;
    if (next.length < 8) return msg($("change-msg"), "New password needs 8+ characters.", "err");
    if (next !== next2) return msg($("change-msg"), "New passwords don't match.", "err");
    const res = await send("CHANGE_MASTER", { current: cur, next });
    if (!res.ok) return msg($("change-msg"), res.error || "Failed.", "err");
    $("cur-pw").value = $("new-pw").value = $("new-pw2").value = "";
    msg(
      $("change-msg"),
      res.pinCleared
        ? "Master password changed. Your PIN was disabled — set a new one below."
        : "Master password changed.",
      "ok"
    );
    if (res.pinCleared) refresh();
  });
});

$("theme-select")?.addEventListener("change", async (e) => {
  const theme = e.target.value;
  await chrome.storage.local.set({ theme });
});

refresh();

// ---- Sync from Bitwarden ---------------------------------------------------
async function showBitwardenLastSync() {
  const { bitwarden_last_sync: last } = await chrome.storage.local.get("bitwarden_last_sync");
  $("bw-last").textContent = last
    ? `Last synced ${new Date(last.at).toLocaleString()}: ${last.added} added, ${last.updated} updated` +
      (last.trashed ? `, ${last.trashed} moved to Trash` : "") +
      (last.conflicts ? `, ${last.conflicts} conflicts` : "") +
      "."
    : "";
}
showBitwardenLastSync();

// Show the password box only for a password-protected export.
$("bw-file")?.addEventListener("change", async () => {
  const file = $("bw-file").files?.[0];
  let kind = null;
  if (file && file.size < 50 * 1024 * 1024) {
    try {
      kind = bitwardenExportKind(JSON.parse(await file.text()));
    } catch {
      /* CSV or not JSON */
    }
  }
  $("bw-pass-wrap").hidden = kind !== "password";
  msg($("bw-msg"), "");
});

$("bw-sync-btn")?.addEventListener("click", () => {
  withLoading($("bw-sync-btn"), async () => {
    const file = $("bw-file").files?.[0];
    if (!file) return msg($("bw-msg"), "Choose your Bitwarden export file first.", "err");
    msg($("bw-msg"), "Reading export…");
    let parsed;
    try {
      parsed = await readBitwardenExport(await file.text(), $("bw-pass").value);
    } catch (e) {
      return msg($("bw-msg"), e.message || "Couldn't read that file.", "err");
    }
    if (!parsed.entries.length) return msg($("bw-msg"), "No items found in that export.", "err");

    const res = await send("BITWARDEN_SYNC", {
      entries: parsed.entries,
      hasIds: parsed.hasIds,
      removeMissing: $("bw-remove").checked,
    });
    if (!res.ok) return msg($("bw-msg"), res.error || "Sync failed.", "err");

    const parts = [`${res.added} added`, `${res.updated} updated`, `${res.unchanged} unchanged`];
    if (res.keptLocal) parts.push(`${res.keptLocal} kept as edited in DrivePass`);
    if (res.trashed) parts.push(`${res.trashed} moved to Trash`);
    let text = "Synced from Bitwarden: " + parts.join(", ") + ".";
    if (res.conflicts.length) {
      text += ` Changed in both apps, so DrivePass's version was kept: ${res.conflicts.join(", ")}.`;
    }
    if (res.keptDeleted.length) {
      text += ` Deleted in Bitwarden but edited here, so kept: ${res.keptDeleted.join(", ")}.`;
    }
    if (res.sync && res.sync.error) text += ` Drive sync failed: ${res.sync.error}`;
    text += " Delete the export file now: it holds your passwords.";
    if ($("bw-remove").checked && !parsed.hasIds) {
      text += " (Deleted items weren't checked: that needs a .json export.)";
    }
    msg($("bw-msg"), text, res.conflicts.length || res.sync?.error ? "err" : "ok");
    $("bw-file").value = "";
    $("bw-pass").value = "";
    $("bw-pass-wrap").hidden = true;
    showBitwardenLastSync();
  });
});
