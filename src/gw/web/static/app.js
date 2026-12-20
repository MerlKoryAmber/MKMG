// MK MG console: the only script. Confirmation of dangerous actions with a modal (no browser dialogs),
// "select all" checkboxes. Everything else is plain HTML forms.
(function () {
  "use strict";
  var overlay = null;

  function confirmDialog(title, message, label, danger) {
    return new Promise(function (resolve) {
      if (!overlay) {
        overlay = document.getElementById("confirm-overlay");
      }
      overlay.querySelector(".modal-title").textContent = title;
      overlay.querySelector(".modal-message").textContent = message;
      var ok = overlay.querySelector("[data-ok]");
      var cancel = overlay.querySelector("[data-cancel]");
      ok.textContent = label;
      ok.className = danger ? "danger" : "";
      overlay.classList.remove("hidden");
      function done(v) {
        overlay.classList.add("hidden");
        ok.onclick = cancel.onclick = null;
        resolve(v);
      }
      ok.onclick = function () { done(true); };
      cancel.onclick = function () { done(false); };
      ok.focus();
    });
  }

  document.addEventListener("submit", function (ev) {
    var form = ev.target;
    var btn = ev.submitter || form.querySelector("[data-confirm]");
    var src = btn && btn.dataset && btn.dataset.confirm ? btn : (form.dataset.confirm ? form : null);
    if (!src || form.dataset.confirmed === "1") { return; }
    ev.preventDefault();
    confirmDialog(src.dataset.confirmTitle || "", src.dataset.confirm, src.dataset.confirmLabel || "OK",
      src.dataset.danger === "1").then(function (yes) {
      if (!yes) { return; }
      form.dataset.confirmed = "1";
      if (btn && btn.name) {
        var h = document.createElement("input");
        h.type = "hidden"; h.name = btn.name; h.value = btn.value;
        form.appendChild(h);
      }
      form.submit();
    });
  });

  document.addEventListener("change", function (ev) {
    var t = ev.target;
    if (t.dataset && t.dataset.selectAll) {
      document.querySelectorAll("input[name='" + t.dataset.selectAll + "']").forEach(function (c) {
        c.checked = t.checked;
      });
    }
    if (t.dataset && t.dataset.autosubmit) { t.form.submit(); }
    if (t.type === "file" && t.closest(".file-pick")) {
      var label = t.closest(".file-pick").querySelector(".file-pick-name");
      if (t.files && t.files.length) { label.textContent = t.files[0].name; }
    }
  });

  // top-right user menu (2fa design): open on click, close on a click outside or Escape
  var menuBtn = document.querySelector("[data-user-menu]");
  if (menuBtn) {
    var drop = menuBtn.parentNode.querySelector(".user-menu-dropdown");
    var setOpen = function (open) {
      drop.classList.toggle("hidden", !open);
      menuBtn.setAttribute("aria-expanded", open ? "true" : "false");
    };
    menuBtn.addEventListener("click", function (ev) {
      ev.stopPropagation();
      setOpen(drop.classList.contains("hidden"));
    });
    document.addEventListener("click", function (ev) {
      if (!drop.contains(ev.target)) { setOpen(false); }
    });
    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape") { setOpen(false); }
    });
  }

  // sortable tables: click a column header (numbers, dates dd.mm.yyyy / yyyy-mm-dd and text)
  function sortKey(text) {
    var s = text.replace(/[\u00a0\u2011]/g, function (c) { return c === "\u2011" ? "-" : " "; }).trim();
    var m = s.match(/^(\d{2})\.(\d{2})\.(\d{4})(?:\s+(\d{2}):(\d{2})(?::(\d{2}))?)?/);
    if (m) { return [0, m[3] + m[2] + m[1] + (m[4] || "00") + (m[5] || "00") + (m[6] || "00")]; }
    m = s.match(/^(\d{4})-(\d{2})-(\d{2})(?:\s+(\d{2}):(\d{2})(?::(\d{2}))?)?/);
    if (m) { return [0, m[1] + m[2] + m[3] + (m[4] || "00") + (m[5] || "00") + (m[6] || "00")]; }
    var n = s.replace(/\s/g, "").replace(",", ".");
    if (/^-?\d+(\.\d+)?$/.test(n)) { return [1, parseFloat(n)]; }
    return [2, s.toLowerCase()];
  }
  function compare(a, b) {
    if (a[0] !== b[0]) { return a[0] - b[0]; }
    if (a[1] < b[1]) { return -1; }
    return a[1] > b[1] ? 1 : 0;
  }
  document.querySelectorAll("table.grid:not(.kv)").forEach(function (table) {
    var head = table.tHead ? table.tHead.rows[0] : table.rows[0];
    var body = table.tBodies[0];
    if (!head || !body || body.rows.length < 2) { return; }
    Array.prototype.forEach.call(head.cells, function (th, col) {
      if (!th.textContent.trim() || th.querySelector("input") || th.colSpan > 1) { return; }
      th.classList.add("sortable");
      th.addEventListener("click", function () {
        var asc = !th.classList.contains("sort-asc");
        Array.prototype.forEach.call(head.cells, function (c) { c.classList.remove("sort-asc", "sort-desc"); });
        th.classList.add(asc ? "sort-asc" : "sort-desc");
        var rows = Array.prototype.slice.call(body.rows).filter(function (r) { return r.cells.length > col; });
        rows.sort(function (x, y) {
          var d = compare(sortKey(x.cells[col].textContent), sortKey(y.cells[col].textContent));
          return asc ? d : -d;
        });
        rows.forEach(function (r) { body.appendChild(r); });
      });
    });
  });

  // rows that open something (Tracking Center: the message log under the list);
  // a link or a control inside the row keeps its own action
  document.querySelectorAll("tr[data-href]").forEach(function (tr) {
    tr.addEventListener("click", function (ev) {
      if (ev.target.closest("a, button, input, select, label")) { return; }
      window.location.href = tr.dataset.href;
    });
  });

  // item editors: show only the value fields of the chosen object type
  function syncType(sel) {
    var box = sel.closest("form");
    box.querySelectorAll("[data-for-type]").forEach(function (el) {
      var types = el.dataset.forType.split(" ");
      var off = types.indexOf(sel.value) < 0;
      el.classList.toggle("hidden", off);
      el.querySelectorAll("input, select, textarea").forEach(function (c) { c.disabled = off; });
    });
  }
  document.querySelectorAll("select[data-type-select]").forEach(function (sel) {
    syncType(sel);
    sel.addEventListener("change", function () { syncType(sel); });
  });
})();
