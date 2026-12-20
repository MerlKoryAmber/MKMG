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
