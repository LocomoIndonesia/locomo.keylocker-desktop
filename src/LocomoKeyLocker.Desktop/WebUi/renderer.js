(function () {
  "use strict";

  const titleEl = document.getElementById("view-title");
  const subtitleEl = document.getElementById("view-subtitle");
  const riskBadgeEl = document.getElementById("risk-badge");
  const fieldsEl = document.getElementById("fields-container");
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

  function setStatus(text) {
    statusEl.textContent = text || "";
    statusEl.classList.toggle("hidden", !text);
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

  function renderSchema(schema, context, clickGuardMs) {
    clearGraceTimers();
    activeSchemaId = schema.schema_id || null;
    activeContext = context || {};
    fieldInputs = {};
    titleEl.textContent = schema.title || "Locomo KeyLocker";
    subtitleEl.textContent = schema.subtitle || "";

    if (schema.risk_level) {
      riskBadgeEl.textContent = schema.risk_level;
      riskBadgeEl.className = "badge risk-" + schema.risk_level;
    } else {
      riskBadgeEl.className = "badge hidden";
    }

    clearChildren(fieldsEl);
    (schema.fields || []).forEach(function (f) {
      if (f.show_if && !context[f.show_if]) return;

      const wrap = document.createElement("div");
      wrap.className = "field";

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

        const boundVal = f.bind && context[f.bind] !== undefined ? String(context[f.bind]) : "";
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
    setStatus("");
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
          renderSchema(msg.schema, {}, ms);
        } else {
          setStatus(msg.message || "");
        }
      }
    });
  }
})();
