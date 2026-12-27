(function () {
  "use strict";

  const appFrameEl = document.getElementById("app");
  const sidebarEl = document.getElementById("sidebar");
  const cardLogoEl = document.getElementById("card-logo");
  const titleEl = document.getElementById("view-title");
  const subtitleEl = document.getElementById("view-subtitle");
  const riskBadgeEl = document.getElementById("risk-badge");
  const authTabsEl = document.getElementById("auth-tabs");
  const tabRegisterBtn = document.getElementById("tab-register");
  const tabLoginBtn = document.getElementById("tab-login");
  const featurePillsEl = document.getElementById("feature-pills");
  const fieldsEl = document.getElementById("fields-container");
  const strengthWrapEl = document.getElementById("strength-wrap");
  const strengthBarEl = document.getElementById("strength-bar");
  const strengthLabelEl = document.getElementById("strength-label");
  const actionsEl = document.getElementById("actions-container");
  const statusEl = document.getElementById("status-bar");
  const navLockBtn = document.getElementById("nav-lock");
  const navPanicBtn = document.getElementById("nav-panic");
  const cardEl = document.querySelector(".card");
  const lockOverlayEl = document.getElementById("vault-lock-overlay");
  const overlayPassEl = document.getElementById("overlay-passphrase");
  const overlayErrorEl = document.getElementById("overlay-error");
  const overlayCancelBtn = document.getElementById("overlay-cancel");
  const overlayUnlockBtn = document.getElementById("overlay-unlock");
  const navButtons = Array.prototype.slice.call(document.querySelectorAll(".nav-item[data-nav]"));

  let activeSchemaId = null;
  let activeContext = {};
  let fieldInputs = {};
  let fieldMeta = [];
  let graceTimers = [];
  let handleManuallyEdited = false;
  let kvRowsContainer = null;

  const HIDE_SIDEBAR_SCHEMAS = new Set([
    "auth.first_run",
    "auth.online_login",
    "auth.login",
    "vault.quick_search",
    "hitl.on_demand",
    "hitl.register_item"
  ]);

  function clearGraceTimers() {
    graceTimers.forEach(function (tid) { clearTimeout(tid); });
    graceTimers = [];
  }

  function clearChildren(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function slugify(val) {
    return String(val || "")
      .toLowerCase()
      .trim()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "");
  }

  function syncAutoHandle() {
    if (handleManuallyEdited) return;
    const handleInp = fieldInputs.handle;
    const nameInp = fieldInputs.name;
    const catInp = fieldInputs.category;
    if (!handleInp || !nameInp || !catInp) return;
    const catSlug = slugify(catInp.value) || "custom";
    const nameSlug = slugify(nameInp.value);
    if (nameSlug) {
      handleInp.value = "lkl://" + catSlug + "/" + nameSlug;
    }
  }

  function setStatus(text, isOk) {
    statusEl.textContent = text || "";
    statusEl.classList.remove("hidden", "ok", "err");
    if (!text) {
      statusEl.classList.add("hidden");
      return;
    }
    if (isOk === true) statusEl.classList.add("ok");
    else if (isOk === false) statusEl.classList.add("err");
  }

  function updateStrength(value) {
    if (!value) {
      strengthBarEl.style.width = "0%";
      strengthLabelEl.textContent = "";
      return;
    }
    let score = 0;
    if (value.length >= 8) score += 1;
    if (value.length >= 12) score += 1;
    if (value.length >= 16) score += 1;
    if (/[A-Z]/.test(value) && /[a-z]/.test(value)) score += 1;
    if (/[0-9]/.test(value) || /[^A-Za-z0-9]/.test(value)) score += 1;

    strengthBarEl.style.width = Math.min(100, score * 20) + "%";
    if (score <= 2) { strengthBarEl.style.background = "#ef4444"; strengthLabelEl.textContent = "Lemah"; }
    else if (score === 3) { strengthBarEl.style.background = "#f59e0b"; strengthLabelEl.textContent = "Cukup"; }
    else if (score === 4) { strengthBarEl.style.background = "#0ea5e9"; strengthLabelEl.textContent = "Kuat"; }
    else { strengthBarEl.style.background = "#22c55e"; strengthLabelEl.textContent = "Sangat Kuat"; }
  }

  function addKvRow(key, value) {
    if (!kvRowsContainer) return;
    const row = document.createElement("div");
    row.className = "kv-row";

    const kInp = document.createElement("input");
    kInp.type = "text";
    kInp.className = "kv-key";
    kInp.placeholder = "KEY_NAME";
    kInp.value = key || "";

    const vInp = document.createElement("input");
    vInp.type = "text";
    vInp.className = "kv-val";
    vInp.placeholder = "value";
    vInp.value = value !== undefined && value !== null ? String(value) : "";

    const rm = document.createElement("button");
    rm.type = "button";
    rm.className = "btn-mini danger";
    rm.textContent = "Hapus";
    rm.addEventListener("click", function () {
      if (row.parentNode) row.parentNode.removeChild(row);
    });

    row.appendChild(kInp);
    row.appendChild(vInp);
    row.appendChild(rm);
    kvRowsContainer.appendChild(row);
  }

  function collectKvJson() {
    if (!kvRowsContainer) return "";
    const out = {};
    const rows = kvRowsContainer.querySelectorAll(".kv-row");
    rows.forEach(function (r) {
      const k = r.querySelector(".kv-key").value.trim();
      const v = r.querySelector(".kv-val").value;
      if (k) out[k] = v;
    });
    return Object.keys(out).length > 0 ? JSON.stringify(out) : "";
  }

  function extractConfigParams(fileName, text) {
    const lower = String(fileName || "").toLowerCase();
    const extracted = {};

    if (lower.endsWith(".json")) {
      try {
        const obj = JSON.parse(text);
        (function flatten(node, prefix) {
          if (!node || typeof node !== "object" || Array.isArray(node)) return;
          Object.keys(node).forEach(function (k) {
            const full = prefix ? prefix + ":" + k : k;
            const val = node[k];
            if (val !== null && typeof val === "object" && !Array.isArray(val)) flatten(val, full);
            else extracted[full] = val === null ? "" : String(val);
          });
        })(obj, "");
      } catch (_err) { }
      return extracted;
    }

    if (lower.endsWith(".env") || lower.indexOf(".env.") >= 0 || lower.endsWith(".ini")) {
      String(text || "").split(/\r?\n/).forEach(function (line) {
        const t = line.trim();
        if (!t || t.startsWith("#") || t.startsWith(";") || t.startsWith("[")) return;
        const eq = t.indexOf("=");
        if (eq > 0) {
          const k = t.slice(0, eq).trim();
          const v = t.slice(eq + 1).trim().replace(/^['"]|['"]$/g, "");
          if (k) extracted[k] = v;
        }
      });
      return extracted;
    }

    return extracted;
  }

  function evaluateVisibleWhen() {
    for (let pass = 0; pass < 2; pass++) {
      fieldMeta.forEach(function (entry) {
        const vw = entry.spec.visible_when;
        if (!vw || !vw.field) return;
        const parentEntry = fieldMeta.find(function (m) { return m.spec.id === vw.field; });
        if (parentEntry && parentEntry.element.classList.contains("hidden")) {
          entry.element.classList.add("hidden");
          return;
        }
        const ctrl = fieldInputs[vw.field];
        const currentVal = ctrl ? (ctrl.type === "checkbox" ? String(ctrl.checked) : String(ctrl.value || "")) : "";
        const allowed = Array.isArray(vw.equals) ? vw.equals : [];
        entry.element.classList.toggle("hidden", allowed.indexOf(currentVal) < 0);
      });
    }
  }

  function postAction(actionId, targetSchema) {
    const payload = {};
    fieldMeta.forEach(function (entry) {
      const id = entry.spec.id;
      if (!id || entry.element.classList.contains("hidden")) return;
      if (entry.spec.type === "kv_editor") {
        const json = collectKvJson();
        if (json) payload[id] = json;
        return;
      }
      if (entry.spec.type === "file") return;
      const inp = fieldInputs[id];
      if (!inp) return;
      payload[id] = inp.type === "checkbox" ? Boolean(inp.checked) : String(inp.value || "");
    });
    if (targetSchema) payload.schema_id = targetSchema;
    if (activeContext && activeContext.approval_id) {
      payload.approval_id = String(activeContext.approval_id);
    }
    if (window.chrome && window.chrome.webview) {
      window.chrome.webview.postMessage({
        ActionId: actionId,
        SchemaId: activeSchemaId,
        Payload: payload
      });
    }
  }

  function navigateTo(schemaId) {
    if (window.chrome && window.chrome.webview) {
      window.chrome.webview.postMessage({
        ActionId: "navigate",
        SchemaId: activeSchemaId,
        Payload: { schema_id: schemaId }
      });
    }
  }

  tabRegisterBtn.addEventListener("click", function () { navigateTo("auth.first_run"); });
  tabLoginBtn.addEventListener("click", function () { navigateTo("auth.online_login"); });
  navLockBtn.addEventListener("click", function () { postAction("lock_vault", null); });
  navPanicBtn.addEventListener("click", function () { postAction("panic_lock", null); });
  navButtons.forEach(function (btn) {
    btn.addEventListener("click", function () {
      navigateTo(btn.getAttribute("data-nav"));
    });
  });

  function renderSchema(schema, context, clickGuardMs) {
    clearGraceTimers();
    activeSchemaId = schema.schema_id || null;
    activeContext = context || {};
    fieldInputs = {};
    fieldMeta = [];
    handleManuallyEdited = Boolean(activeContext.handle);
    kvRowsContainer = null;

    titleEl.textContent = schema.title || "Locomo KeyLocker";
    subtitleEl.textContent = schema.subtitle || "";

    const showSidebar = !HIDE_SIDEBAR_SCHEMAS.has(activeSchemaId || "");
    sidebarEl.classList.toggle("hidden", !showSidebar);
    cardLogoEl.classList.toggle("hidden", showSidebar);
    appFrameEl.classList.toggle("auth-mode", !showSidebar);

    navButtons.forEach(function (btn) {
      btn.classList.toggle("active", btn.getAttribute("data-nav") === activeSchemaId);
    });

    const isOnboarding = activeSchemaId === "auth.first_run" || activeSchemaId === "auth.online_login";
    authTabsEl.classList.toggle("hidden", !isOnboarding);
    featurePillsEl.classList.toggle("hidden", !isOnboarding);
    tabRegisterBtn.classList.toggle("active", activeSchemaId === "auth.first_run");
    tabLoginBtn.classList.toggle("active", activeSchemaId === "auth.online_login");

    strengthWrapEl.classList.add("hidden");
    updateStrength("");

    if (schema.risk_level) {
      riskBadgeEl.textContent = schema.risk_level;
      riskBadgeEl.className = "badge risk-" + schema.risk_level;
    } else {
      riskBadgeEl.className = "badge hidden";
    }

    const defaultHalfIds = new Set(["full_name", "email", "name", "handle"]);

    clearChildren(fieldsEl);
    (schema.fields || []).forEach(function (f) {
      if (f.show_if && !activeContext[f.show_if]) return;

      const wrap = document.createElement("div");
      const isHalf = f.half === true || (f.id && defaultHalfIds.has(f.id));
      wrap.className = "field" + (isHalf ? " half" : "");

      if (f.type === "checkbox") {
        const row = document.createElement("label");
        row.className = "check-row";
        const cb = document.createElement("input");
        cb.type = "checkbox";
        const span = document.createElement("span");
        span.textContent = f.label || "";
        row.appendChild(cb);
        row.appendChild(span);
        wrap.appendChild(row);
        if (f.id) fieldInputs[f.id] = cb;
      } else {
        const lbl = document.createElement("label");
        lbl.textContent = f.label || f.id || "";
        wrap.appendChild(lbl);

        const boundVal = f.bind && activeContext[f.bind] !== undefined ? String(activeContext[f.bind]) : "";
        if (f.type === "code_readonly" || f.type === "hash" || f.type === "badge") {
          const box = document.createElement("div");
          box.className = "code-box";
          box.textContent = boundVal || "-";
          wrap.appendChild(box);
        } else if (f.type === "kv_editor") {
          const editor = document.createElement("div");
          editor.className = "kv-editor";
          kvRowsContainer = document.createElement("div");
          kvRowsContainer.style.display = "flex";
          kvRowsContainer.style.flexDirection = "column";
          kvRowsContainer.style.gap = "6px";
          const addBtn = document.createElement("button");
          addBtn.type = "button";
          addBtn.className = "btn-mini";
          addBtn.textContent = "+ Tambah Parameter";
          addBtn.addEventListener("click", function () { addKvRow("", ""); });
          editor.appendChild(kvRowsContainer);
          editor.appendChild(addBtn);
          wrap.appendChild(editor);
        } else if (f.type === "file") {
          const finp = document.createElement("input");
          finp.type = "file";
          finp.addEventListener("change", function () {
            const file = finp.files && finp.files[0];
            if (!file) return;
            const reader = new FileReader();
            reader.onload = function () {
              const text = String(reader.result || "");
              if (fieldInputs.file_content) fieldInputs.file_content.value = text;
              if (fieldInputs.name && !fieldInputs.name.value) {
                fieldInputs.name.value = file.name;
                syncAutoHandle();
              }
              const params = extractConfigParams(file.name, text);
              const keys = Object.keys(params);
              if (keys.length > 0 && kvRowsContainer) {
                clearChildren(kvRowsContainer);
                keys.forEach(function (k) { addKvRow(k, params[k]); });
                setStatus("Berhasil mengekstrak " + keys.length + " parameter dari " + file.name + ".", true);
              } else {
                setStatus("File '" + file.name + "' dimuat. Tambahkan deskripsi bila perlu.", true);
              }
            };
            reader.readAsText(file);
          });
          wrap.appendChild(finp);
          if (f.id) fieldInputs[f.id] = finp;
        } else if (f.type === "select") {
          const sel = document.createElement("select");
          (f.options || []).forEach(function (opt) {
            const o = document.createElement("option");
            o.value = opt;
            o.textContent = opt;
            sel.appendChild(o);
          });
          sel.addEventListener("change", function () {
            evaluateVisibleWhen();
            if (f.id === "category") syncAutoHandle();
          });
          wrap.appendChild(sel);
          if (f.id) fieldInputs[f.id] = sel;
        } else if (f.type === "textarea") {
          const ta = document.createElement("textarea");
          ta.rows = 3;
          ta.placeholder = f.placeholder || "";
          ta.value = boundVal;
          wrap.appendChild(ta);
          if (f.id) fieldInputs[f.id] = ta;
        } else {
          const inp = document.createElement("input");
          inp.type = f.type === "password" ? "password" : "text";
          inp.placeholder = f.placeholder || "";
          inp.value = boundVal;
          if (f.id === "local_master_passphrase" || f.id === "new_passphrase") {
            strengthWrapEl.classList.remove("hidden");
            inp.addEventListener("input", function () { updateStrength(inp.value); });
          }
          if (f.id === "name") {
            inp.addEventListener("input", syncAutoHandle);
          }
          if (f.id === "handle") {
            inp.addEventListener("input", function () {
              handleManuallyEdited = true;
              inp.value = inp.value.toLowerCase().replace(/\s+/g, "-");
            });
          }
          wrap.appendChild(inp);
          if (f.id) fieldInputs[f.id] = inp;
        }
      }

      fieldMeta.push({ spec: f, element: wrap });
      fieldsEl.appendChild(wrap);
    });

    evaluateVisibleWhen();

    clearChildren(actionsEl);
    const graceMs = Number(clickGuardMs || 0);
    (schema.actions || []).forEach(function (a) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.textContent = a.label || a.id;
      if (a.style === "primary" || a.style === "danger") {
        btn.classList.add(a.style);
      }
      if (a.require_grace && graceMs > 0) {
        btn.disabled = true;
        const tid = setTimeout(function () { btn.disabled = false; }, graceMs);
        graceTimers.push(tid);
      }
      btn.addEventListener("click", function () {
        postAction(a.id, a.target_schema || null);
      });
      actionsEl.appendChild(btn);
    });

    const shouldBlur = Boolean(
      context && context.vault_locked === true &&
      (schema.schema_id === "hitl.register_item" || schema.schema_id === "hitl.on_demand")
    );
    setLockOverlay(shouldBlur);

    setStatus("", null);
  }

  function setLockOverlay(locked) {
    if (!cardEl || !lockOverlayEl) return;
    if (locked) {
      cardEl.classList.add("is-locked");
      lockOverlayEl.classList.remove("hidden");
      if (overlayErrorEl) { overlayErrorEl.textContent = ""; overlayErrorEl.classList.add("hidden"); }
      if (overlayPassEl) {
        overlayPassEl.value = "";
        setTimeout(function () { overlayPassEl.focus(); }, 120);
      }
    } else {
      cardEl.classList.remove("is-locked");
      lockOverlayEl.classList.add("hidden");
      if (overlayPassEl) overlayPassEl.value = "";
      if (overlayErrorEl) { overlayErrorEl.textContent = ""; overlayErrorEl.classList.add("hidden"); }
    }
  }

  function submitOverlayUnlock() {
    if (!overlayPassEl) return;
    const pass = overlayPassEl.value || "";
    if (!pass) {
      if (overlayErrorEl) {
        overlayErrorEl.textContent = "Masukkan Master Passphrase terlebih dahulu.";
        overlayErrorEl.classList.remove("hidden");
      }
      return;
    }
    if (overlayUnlockBtn) overlayUnlockBtn.disabled = true;
    const msg = {
      ActionId: "unlock_overlay",
      SchemaId: activeSchemaId,
      Payload: { master_passphrase: pass }
    };
    if (window.chrome && window.chrome.webview) {
      window.chrome.webview.postMessage(msg);
    }
  }

  if (overlayUnlockBtn) overlayUnlockBtn.addEventListener("click", submitOverlayUnlock);
  if (overlayPassEl) {
    overlayPassEl.addEventListener("keydown", function (ev) {
      if (ev.key === "Enter") { ev.preventDefault(); submitOverlayUnlock(); }
    });
  }
  if (overlayCancelBtn) {
    overlayCancelBtn.addEventListener("click", function () {
      setLockOverlay(false);
      postAction("deny", null);
    });
  }

  if (window.chrome && window.chrome.webview) {
    window.chrome.webview.addEventListener("message", function (ev) {
      const msg = ev.data || {};
      if (msg.type === "render_schema" && msg.schema) {
        renderSchema(msg.schema, msg.context || {}, msg.click_guard_ms || 0);
      } else if (msg.type === "bridge_response") {
        if (overlayUnlockBtn) overlayUnlockBtn.disabled = false;
        if (msg.evt === "overlay_unlocked") {
          setLockOverlay(false);
          setStatus(msg.message || "Brankas terbuka.", true);
          return;
        }
        if (msg.evt === "overlay_unlock_failed") {
          if (overlayErrorEl) {
            overlayErrorEl.textContent = msg.message || "Master Passphrase salah.";
            overlayErrorEl.classList.remove("hidden");
          }
          if (overlayPassEl) { overlayPassEl.focus(); overlayPassEl.select(); }
          return;
        }
        if (msg.schema) {
          const ms = msg.click_guard_ms !== undefined
            ? msg.click_guard_ms
            : (msg.schema.window ? msg.schema.window.click_guard_ms : 0);
          renderSchema(msg.schema, msg.context || {}, ms);
          if (msg.message && msg.message !== "OK") {
            setStatus(msg.message, Boolean(msg.ok));
          }
        } else {
          setStatus(msg.message || "", Boolean(msg.ok));
        }
      }
    });
  }
})();
