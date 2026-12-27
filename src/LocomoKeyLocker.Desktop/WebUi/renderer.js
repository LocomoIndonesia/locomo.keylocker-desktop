(function () {
  "use strict";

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

  let activeSchemaId = null;
  let activeContext = {};
  let fieldInputs = {};
  let graceTimers = [];

  function clearGraceTimers() {
    graceTimers.forEach(function (tid) { clearTimeout(tid); });
    graceTimers = [];
  }

  function clearChildren(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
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

    const pct = Math.min(100, score * 20);
    strengthBarEl.style.width = pct + "%";
    if (score <= 2) {
      strengthBarEl.style.background = "#ef4444";
      strengthLabelEl.textContent = "Lemah";
    } else if (score === 3) {
      strengthBarEl.style.background = "#f59e0b";
      strengthLabelEl.textContent = "Cukup";
    } else if (score === 4) {
      strengthBarEl.style.background = "#0ea5e9";
      strengthLabelEl.textContent = "Kuat";
    } else {
      strengthBarEl.style.background = "#22c55e";
      strengthLabelEl.textContent = "Sangat Kuat";
    }
  }

  function postAction(actionId, targetSchema) {
    const payload = {};
    Object.keys(fieldInputs).forEach(function (key) {
      const inp = fieldInputs[key];
      payload[key] = inp.type === "checkbox" ? Boolean(inp.checked) : String(inp.value || "");
    });
    if (targetSchema) {
      payload.schema_id = targetSchema;
    }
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

  function renderSchema(schema, context, clickGuardMs) {
    clearGraceTimers();
    activeSchemaId = schema.schema_id || null;
    activeContext = context || {};
    fieldInputs = {};
    titleEl.textContent = schema.title || "Locomo KeyLocker";
    subtitleEl.textContent = schema.subtitle || "";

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

    const halfWidthIds = new Set(["full_name", "email", "name", "handle"]);

    clearChildren(fieldsEl);
    (schema.fields || []).forEach(function (f) {
      if (f.show_if && !activeContext[f.show_if]) return;

      const wrap = document.createElement("div");
      wrap.className = "field" + (f.id && halfWidthIds.has(f.id) ? " half" : "");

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
        } else if (f.type === "select") {
          const sel = document.createElement("select");
          (f.options || []).forEach(function (opt) {
            const o = document.createElement("option");
            o.value = opt;
            o.textContent = opt;
            sel.appendChild(o);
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
          wrap.appendChild(inp);
          if (f.id) fieldInputs[f.id] = inp;
        }
      }
      fieldsEl.appendChild(wrap);
    });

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
        const tid = setTimeout(function () {
          btn.disabled = false;
        }, graceMs);
        graceTimers.push(tid);
      }
      btn.addEventListener("click", function () {
        postAction(a.id, a.target_schema || null);
      });
      actionsEl.appendChild(btn);
    });
    setStatus("", null);
  }

  if (window.chrome && window.chrome.webview) {
    window.chrome.webview.addEventListener("message", function (ev) {
      const msg = ev.data || {};
      if (msg.type === "render_schema" && msg.schema) {
        renderSchema(msg.schema, msg.context || {}, msg.click_guard_ms || 0);
      } else if (msg.type === "bridge_response") {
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
