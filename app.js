/* Password Vault - phone app screens. All crypto is in vault.js. */
"use strict";

(function () {
  const APP_VERSION = "1.0.0";
  const STORE_KEY = "pv.vault";           // encrypted vault document (never plaintext)
  const META_KEY = "pv.meta";             // { changedAt, exportedAt } timestamps only
  const IDLE_LOCK_MS = 5 * 60 * 1000;     // lock after 5 minutes without use
  const AWAY_LOCK_MS = 60 * 1000;         // lock 1 minute after leaving the app
  const CLIP_CLEAR_MS = 30 * 1000;

  PV.setScrypt(PV.workerScrypt("scrypt-worker.js"));

  const $ = (id) => document.getElementById(id);
  const screens = ["lock", "list", "detail", "edit", "settings"];

  // Unlocked state lives only in memory, and only while unlocked.
  let session = null;        // { key, header, entries, docText }
  let current = null;        // entry being viewed / edited
  let pendingImport = null;  // vault text picked from Files, waiting for its password
  let failedAttempts = 0;
  let lastActive = Date.now();
  let hiddenAt = null;
  let clipTimer = null;
  let toastTimer = null;
  let lockMode = "unlock";   // "unlock" | "create"

  // ---- storage --------------------------------------------------------------

  const storedVault = () => localStorage.getItem(STORE_KEY);
  const meta = () => { try { return JSON.parse(localStorage.getItem(META_KEY)) || {}; } catch (e) { return {}; } };
  const setMeta = (m) => localStorage.setItem(META_KEY, JSON.stringify({ ...meta(), ...m }));

  function writeVault(docText, { imported = false } = {}) {
    try {
      localStorage.setItem(STORE_KEY, docText);
    } catch (e) {
      throw new PV.VaultError("This phone is out of storage for the app. Nothing was saved.");
    }
    const t = Date.now();
    setMeta(imported ? { changedAt: t, exportedAt: t } : { changedAt: t });
    if (navigator.storage && navigator.storage.persist) navigator.storage.persist().catch(() => {});
  }

  async function persist() {
    const docText = await PV.seal(session.key, session.header, session.entries);
    writeVault(docText);
    session.docText = docText;
  }

  // ---- navigation & helpers -------------------------------------------------

  function show(name) {
    for (const s of screens) $(s).hidden = s !== name;
    window.scrollTo(0, 0);
  }

  function toast(text, ms = 2500) {
    const t = $("toast");
    t.textContent = text;
    t.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { t.hidden = true; }, ms);
  }

  function busy(on, text = "Unlocking…") {
    $("busy-text").textContent = text;
    $("busy").hidden = !on;
  }

  function clearInputs(root) {
    root.querySelectorAll("input[type=password], input[type=text], input[type=url], input[type=search], textarea")
      .forEach((i) => { i.value = ""; });
  }

  function fmtDate(sec) {
    return new Date(sec * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
  }

  function safeHref(url) {
    const u = (url || "").trim();
    if (!u) return null;
    const withScheme = /^[a-z][a-z0-9+.-]*:/i.test(u) ? u : "https://" + u;
    try {
      const parsed = new URL(withScheme);
      return (parsed.protocol === "https:" || parsed.protocol === "http:") ? parsed.href : null;
    } catch (e) { return null; }
  }

  // ---- lock screen ------------------------------------------------------------

  function showLock(message = "") {
    const hasVault = !!storedVault() || !!pendingImport;
    lockMode = hasVault ? "unlock" : "create";
    renderLock();
    setLockMsg(message, false);
    show("lock");
  }

  function setLockMsg(text, isError) {
    const m = $("unlock-msg");
    m.textContent = text;
    m.classList.toggle("info", !isError);
  }

  function renderLock() {
    const unlocking = lockMode === "unlock";
    $("unlock-form").hidden = !unlocking;
    $("create-form").hidden = unlocking;
    $("import-note").hidden = !pendingImport;
    $("import-note").textContent = pendingImport
      ? `Opening “${pendingImport.name}”. Enter the master password for that file.` : "";
    $("lock-new").hidden = !(unlocking && storedVault() && !pendingImport);
    $("lock-back").hidden = !(pendingImport || (!unlocking && storedVault()));
    $("lock-import").hidden = !!pendingImport;
    const standalone = window.matchMedia("(display-mode: standalone)").matches || navigator.standalone;
    $("install-hint").hidden = !!standalone;
    setTimeout(() => (unlocking ? $("unlock-pw") : $("create-pw")).focus(), 50);
  }

  async function unlock(ev) {
    ev.preventDefault();
    const pw = $("unlock-pw").value;
    const docText = pendingImport ? pendingImport.text : storedVault();
    if (!pw || !docText) return;
    setLockMsg("", false);
    busy(true);
    try {
      const v = await PV.open(docText, pw);
      if (pendingImport) {
        writeVault(docText, { imported: true });
        toast(`Opened “${pendingImport.name}” on this phone.`);
        pendingImport = null;
      }
      session = { ...v, docText };
      failedAttempts = 0;
      $("unlock-pw").value = "";
      setLockMsg("", false);
      lastActive = Date.now();
      $("search").value = "";
      renderList();
      show("list");
    } catch (e) {
      $("unlock-pw").value = "";
      if (e instanceof PV.WrongPasswordError) {
        failedAttempts++;
        const wait = Math.min(30, 2 ** (failedAttempts - 1));
        setLockMsg(`${e.message} Try again in ${wait} s.`, true);
        $("unlock-btn").disabled = true;
        setTimeout(() => { $("unlock-btn").disabled = false; }, wait * 1000);
      } else {
        setLockMsg(e.message || String(e), true);
      }
    } finally {
      busy(false);
    }
  }

  async function createVault(ev) {
    ev.preventDefault();
    const pw = $("create-pw").value, pw2 = $("create-pw2").value;
    const msg = $("create-msg");
    msg.textContent = "";
    if (pw !== pw2) { msg.textContent = "The two passwords don't match."; return; }
    try { PV.checkMaster(pw); } catch (e) { msg.textContent = e.message; return; }
    if (storedVault() && !confirm("This replaces the vault already on this phone. Its passwords will be gone unless you saved a copy. Continue?")) return;
    busy(true, "Creating your vault…");
    try {
      const v = await PV.create(pw);
      writeVault(v.docText);
      setMeta({ exportedAt: 0 });
      session = v;
      clearInputs($("create-form"));
      renderList();
      show("list");
      toast("Vault created. Save a backup copy from Settings.");
    } catch (e) {
      msg.textContent = e.message || String(e);
    } finally {
      busy(false);
    }
  }

  function lock(reason = "") {
    if (session) {
      session.entries = [];
      session.key = null;
    }
    session = null;
    current = null;
    screens.forEach((s) => clearInputs($(s)));
    $("d-password").textContent = "";
    $("entries").replaceChildren();
    $("toast").hidden = true;
    showLock(reason);
  }

  // ---- list -------------------------------------------------------------------

  function renderList() {
    const ul = $("entries");
    const items = PV.search(session.entries, $("search").value);
    ul.replaceChildren(...items.map((e) => {
      const li = document.createElement("li");
      const btn = document.createElement("button");
      btn.type = "button";
      const t = document.createElement("span");
      t.className = "t";
      t.textContent = e.title;
      const s = document.createElement("span");
      s.className = "s";
      s.textContent = e.username || e.url || " ";
      btn.append(t, s);
      btn.addEventListener("click", () => openDetail(e.id));
      li.append(btn);
      return li;
    }));
    $("empty").hidden = session.entries.length > 0;
  }

  // ---- detail -----------------------------------------------------------------

  function openDetail(id) {
    current = session.entries.find((e) => e.id === id);
    if (!current) return;
    $("d-title").textContent = current.title;
    $("d-username").textContent = current.username || "—";
    setReveal(false);
    const href = safeHref(current.url);
    $("d-url-row").hidden = !current.url;
    $("d-url").textContent = current.url;
    if (href) $("d-url").href = href; else $("d-url").removeAttribute("href");
    $("d-notes-row").hidden = !current.notes;
    $("d-notes").textContent = current.notes;
    $("d-meta").textContent = `Last changed ${fmtDate(current.modified)}`;
    show("detail");
  }

  function setReveal(on) {
    $("d-password").textContent = on ? (current.password || "—") : (current.password ? "••••••••••" : "—");
    $("d-reveal").textContent = on ? "Hide" : "Show";
    $("d-reveal").dataset.on = on ? "1" : "";
  }

  async function copy(field) {
    const value = current && current[field];
    if (!value) { toast("Nothing to copy."); return; }
    try {
      await navigator.clipboard.writeText(value);
    } catch (e) {
      toast("Couldn't copy. Tap Show and copy it by hand.");
      return;
    }
    toast(field === "password" ? "Password copied." : "Username copied.");
    if (field === "password") {
      clearTimeout(clipTimer);
      // Best effort: iPhone only allows this while the app is open.
      clipTimer = setTimeout(() => {
        if (document.visibilityState === "visible") navigator.clipboard.writeText("").catch(() => {});
      }, CLIP_CLEAR_MS);
    }
  }

  async function deleteCurrent() {
    if (!current || !confirm(`Delete “${current.title}”? This can't be undone.`)) return;
    const id = current.id;
    const before = session.entries;
    session.entries = session.entries.filter((e) => e.id !== id);
    try {
      await persist();
    } catch (e) {
      session.entries = before;
      alert(e.message);
      return;
    }
    current = null;
    renderList();
    show("list");
    toast("Deleted.");
  }

  // ---- edit -------------------------------------------------------------------

  function openEdit(entry) {
    current = entry || null;
    $("edit-heading").textContent = entry ? "Edit" : "New";
    $("e-title").value = entry ? entry.title : "";
    $("e-username").value = entry ? entry.username : "";
    $("e-password").value = entry ? entry.password : "";
    $("e-url").value = entry ? entry.url : "";
    $("e-notes").value = entry ? entry.notes : "";
    setPwVisible(false);
    $("gen").open = false;
    updateStrength();
    show("edit");
    if (!entry) setTimeout(() => $("e-title").focus(), 50);
  }

  function setPwVisible(on) {
    $("e-password").type = on ? "text" : "password";
    $("e-show").textContent = on ? "Hide" : "Show";
  }

  function updateStrength() {
    $("e-strength").textContent = "Strength: " + PV.strength($("e-password").value)[1];
  }

  function generate() {
    try {
      $("e-password").value = PV.generatePassword(Number($("g-length").value), {
        upper: $("g-upper").checked, lower: $("g-lower").checked, digits: $("g-digits").checked,
        symbols: $("g-symbols").checked, avoidAmbiguous: $("g-ambig").checked,
      });
      setPwVisible(true);
      updateStrength();
    } catch (e) {
      toast(e.message);
    }
  }

  async function saveEdit() {
    const title = $("e-title").value.trim();
    if (!title) { toast("Give it a title."); $("e-title").focus(); return; }
    const fields = {
      title, username: $("e-username").value.trim(), password: $("e-password").value,
      url: $("e-url").value.trim(), notes: $("e-notes").value,
    };
    const before = session.entries;
    let saved;
    if (current) {
      saved = { ...current, ...fields, modified: Date.now() / 1000 };
      session.entries = session.entries.map((e) => (e.id === saved.id ? saved : e));
    } else {
      saved = PV.newEntry(fields);
      session.entries = [...session.entries, saved];
    }
    try {
      await persist();
    } catch (e) {
      session.entries = before;
      alert(e.message);
      return;
    }
    renderList();
    openDetail(saved.id);
    toast("Saved.");
  }

  // ---- settings: backup, import, change password, forget ---------------------

  function renderSettings() {
    const m = meta();
    const status = $("backup-status");
    if (!m.exportedAt) {
      status.textContent = "⚠️ You haven't saved a backup copy from this phone yet.";
    } else if ((m.changedAt || 0) > m.exportedAt) {
      status.textContent = `⚠️ Changed since your last backup (${fmtDate(m.exportedAt / 1000)}).`;
    } else {
      status.textContent = `✓ Backed up ${fmtDate(m.exportedAt / 1000)}.`;
    }
    $("app-version").textContent = APP_VERSION;
    show("settings");
  }

  async function exportVault() {
    const text = session ? session.docText : storedVault();
    if (!text) return;
    const file = new File([text], "my_vault.pwv", { type: "application/octet-stream" });
    try {
      if (navigator.canShare && navigator.canShare({ files: [file] })) {
        await navigator.share({ files: [file], title: "Password Vault backup" });
      } else {
        const a = document.createElement("a");
        a.href = URL.createObjectURL(file);
        a.download = "my_vault.pwv";
        document.body.append(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(a.href), 10000);
      }
      setMeta({ exportedAt: Date.now() });
      renderSettings();
      toast("Vault file saved.");
    } catch (e) {
      if (e && e.name === "AbortError") return;  // user closed the share sheet
      toast("Couldn't save the file: " + (e.message || e));
    }
  }

  function pickFile() {
    $("file").value = "";
    $("file").click();
  }

  async function filePicked() {
    const f = $("file").files[0];
    if (!f) return;
    if (f.size > 20 * 1024 * 1024) { toast("That file is too big to be a vault."); return; }
    const text = await f.text();
    let ok = false;
    try { ok = JSON.parse(text).header.magic === PV.MAGIC; } catch (e) { ok = false; }
    if (!ok) { toast("That file isn't a Password Vault file (.pwv)."); return; }
    if (storedVault() && !confirm("Opening this file replaces the vault on this phone (once you enter its password). Make sure you've saved a backup of the current one. Continue?")) return;
    pendingImport = { name: f.name, text };
    lock();
  }

  async function changeMaster(ev) {
    ev.preventDefault();
    const cur = $("c-current").value, n1 = $("c-new").value, n2 = $("c-new2").value;
    const msg = $("change-msg");
    msg.textContent = "";
    if (n1 !== n2) { msg.textContent = "New passwords don't match."; return; }
    try { PV.checkMaster(n1); } catch (e) { msg.textContent = e.message; return; }
    busy(true, "Changing password…");
    try {
      await PV.open(session.docText, cur);  // proves the current password
      const { header, key } = await PV.newHeaderAndKey(n1, session.header.kdf);
      const docText = await PV.seal(key, header, session.entries);
      writeVault(docText);
      Object.assign(session, { header, key, docText });
      clearInputs($("change-form"));
      toast("Master password changed. Save a new backup copy.", 4000);
      renderSettings();
    } catch (e) {
      msg.textContent = e instanceof PV.WrongPasswordError ? "Current password is wrong." : (e.message || String(e));
    } finally {
      busy(false);
    }
  }

  function forget() {
    if (!confirm("Remove the vault from this phone? Make sure you have a backup copy of the vault file; without it these passwords are gone.")) return;
    if (!confirm("Are you sure? This can't be undone.")) return;
    localStorage.removeItem(STORE_KEY);
    localStorage.removeItem(META_KEY);
    pendingImport = null;
    lock("Vault removed from this phone.");
  }

  // ---- auto-lock ----------------------------------------------------------------

  ["pointerdown", "keydown", "input", "scroll"].forEach((t) =>
    document.addEventListener(t, () => { lastActive = Date.now(); }, { passive: true, capture: true }));

  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "hidden") {
      hiddenAt = Date.now();
    } else {
      if (session && hiddenAt && Date.now() - hiddenAt > AWAY_LOCK_MS) lock("Locked while you were away.");
      hiddenAt = null;
    }
  });

  setInterval(() => {
    if (session && document.visibilityState === "visible" && Date.now() - lastActive > IDLE_LOCK_MS) {
      lock("Locked after 5 minutes without use.");
    }
  }, 5000);

  // ---- wire up --------------------------------------------------------------------

  $("unlock-form").addEventListener("submit", unlock);
  $("create-form").addEventListener("submit", createVault);
  $("create-pw").addEventListener("input", () => {
    $("create-strength").textContent = "Strength: " + PV.strength($("create-pw").value)[1] + ". Four random words works well.";
  });
  $("lock-import").addEventListener("click", pickFile);
  $("lock-new").addEventListener("click", () => { lockMode = "create"; renderLock(); });
  $("lock-back").addEventListener("click", () => { pendingImport = null; showLock(); });

  $("list-lock").addEventListener("click", () => lock("Locked."));
  $("list-settings").addEventListener("click", renderSettings);
  $("search").addEventListener("input", renderList);
  $("add").addEventListener("click", () => openEdit(null));

  $("detail-back").addEventListener("click", () => { current = null; show("list"); });
  $("detail-edit").addEventListener("click", () => openEdit(current));
  $("d-reveal").addEventListener("click", () => setReveal(!$("d-reveal").dataset.on));
  document.querySelectorAll("[data-copy]").forEach((b) => b.addEventListener("click", () => copy(b.dataset.copy)));
  $("detail-delete").addEventListener("click", deleteCurrent);

  $("edit-cancel").addEventListener("click", () => (current ? openDetail(current.id) : show("list")));
  $("edit-save").addEventListener("click", saveEdit);
  $("edit-form").addEventListener("submit", (e) => { e.preventDefault(); saveEdit(); });
  $("e-show").addEventListener("click", () => setPwVisible($("e-password").type === "password"));
  $("e-password").addEventListener("input", updateStrength);
  $("g-length").addEventListener("input", () => { $("g-length-val").textContent = $("g-length").value; });
  $("g-make").addEventListener("click", generate);

  $("settings-back").addEventListener("click", () => show("list"));
  $("export").addEventListener("click", exportVault);
  $("import").addEventListener("click", pickFile);
  $("file").addEventListener("change", filePicked);
  $("change-form").addEventListener("submit", changeMaster);
  $("settings-lock").addEventListener("click", () => lock("Locked."));
  $("forget").addEventListener("click", forget);

  if ("serviceWorker" in navigator && location.protocol === "https:") {
    navigator.serviceWorker.register("sw.js").catch(() => {});
  }

  showLock();
})();
