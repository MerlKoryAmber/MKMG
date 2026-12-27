// MK MG console: the only script. Confirmation of dangerous actions with a modal (no browser dialogs),
// "select all" checkboxes. Everything else is plain HTML forms.
(function () {
  "use strict";
  var overlay = null;
  var SCROLL_KEY = "mkmg-scroll";
  // what scrolls: the content under the top bar; on a phone, the page itself
  var content = document.querySelector("main.content");
  function scroller() {
    return content && getComputedStyle(content).overflowY === "auto" ? content : document.scrollingElement;
  }

  // a POST form brings its page back where it was (no jump to the top after each change)
  function saveScroll(form) {
    if ((form.method || "").toLowerCase() !== "post") { return; }
    try {
      sessionStorage.setItem(SCROLL_KEY,
        JSON.stringify({path: location.pathname, y: scroller().scrollTop, at: Date.now(),
          list: (document.querySelector(".rule-list .table-wrap") || {}).scrollTop}));
    } catch (e) { /* storage off: the page simply opens at the top */ }
  }

  // Mail Filter: what is changed in a rule waits for its Save; leaving the page with changes asks first
  var ANY = "*any*";
  var ruleForm = null;
  function ruleState() { return new URLSearchParams(new FormData(ruleForm)).toString(); }
  function pending(sel) {  // chosen in the list, "Add" not pressed
    if (!sel.value) { return false; }
    return sel.value !== ANY || !!inBlock(sel.closest("[data-block]")).length;
  }
  function inBlock(block) { return block.querySelectorAll("tr[data-object]:not(.hidden)"); }
  function syncBlock(block) {
    var rows = Array.prototype.slice.call(inBlock(block));
    var names = rows.map(function (r) { return r.dataset.object; });
    var hasFinal = rows.some(function (r) { return r.dataset.final; });
    block.querySelector("tr.empty").classList.toggle("hidden", rows.length > 0);
    var mode = block.querySelector("[data-mode]");
    if (mode) { mode.classList.toggle("hidden", !rows.length); }
    var sel = block.querySelector("[data-add-list]");
    var any = null;
    Array.prototype.forEach.call(sel.options, function (o) {
      if (o.value === ANY) { any = o; return; }
      if (!o.value) { return; }
      o.hidden = o.disabled = names.indexOf(o.value) >= 0 || (hasFinal && !!o.dataset.final);
    });
    if (any) { any.textContent = rows.length ? any.dataset.filled : any.dataset.empty; }
    sel.value = any && !rows.length ? ANY : "";
  }
  function putObject(row, on) {
    if (on) { row.parentNode.insertBefore(row, row.parentNode.querySelector("tr.empty")); }
    row.classList.toggle("hidden", !on);
    row.querySelector("input[type=hidden]").disabled = !on;
  }
  function addChosen(sel) {
    if (!pending(sel)) { return; }
    var block = sel.closest("[data-block]"), v = sel.value;
    if (v === ANY) {
      Array.prototype.forEach.call(inBlock(block), function (r) { putObject(r, false); });
    } else {
      Array.prototype.forEach.call(block.querySelectorAll("tr[data-object]"), function (r) {
        if (r.dataset.object === v) { putObject(r, true); }
      });
    }
    syncBlock(block);
  }
  var ruleSaved = null;
  function ruleDirty() {
    return !!ruleForm && ruleSaved !== null && (ruleForm.dataset.dirty === "1" || ruleState() !== ruleSaved ||
      Array.prototype.some.call(ruleForm.querySelectorAll("[data-add-list]"), pending));
  }
  function markRule() {
    var dirty = ruleDirty();
    var mark = ruleForm.querySelector("[data-unsaved]");
    if (!mark) { return; }  // a question is shown: it has its own buttons
    mark.classList.toggle("hidden", !dirty);
  }
  // what would be lost: the open rule, the dragged order, or null. "form" / "link" is what the user goes on with
  var orderForm = document.getElementById("rule-order");
  function leaveQuestion(form, link) {
    var lost = null;
    if (form !== ruleForm && !(link && link.hasAttribute("data-discard")) && ruleDirty()) { lost = ruleForm; }
    else if (orderForm && form !== orderForm && !orderForm.classList.contains("hidden") &&
             !(link && link.hasAttribute("data-discard-order"))) { lost = orderForm; }
    return lost && {dataset: {confirm: lost.dataset.leave, confirmLabel: lost.dataset.leaveLabel, danger: "1"}};
  }
  function startRule() {
    ruleForm = document.getElementById("rule-form");
    ruleSaved = null;
    if (!ruleForm) { return; }
    ruleForm.querySelectorAll("[data-block]").forEach(syncBlock);
    ruleSaved = ruleState();
    ruleForm.addEventListener("input", markRule);
    ruleForm.addEventListener("change", markRule);
    ruleForm.addEventListener("click", function (ev) {
      var out = ev.target.closest("[data-take-out]"), add = ev.target.closest("[data-add]");
      if (!out && !add) { return; }
      var block = (out || add).closest("[data-block]");
      if (out) { putObject(out.closest("tr"), false); syncBlock(block); }
      else { addChosen(block.querySelector("[data-add-list]")); }
      block.querySelector("[data-add-list]").focus({preventScroll: true});
      markRule();
    });
    // an object chosen in a list goes with Save even without "Add"
    ruleForm.addEventListener("submit", function () {
      ruleForm.querySelectorAll("[data-add-list]").forEach(addChosen);
    });
  }
  startRule();

  // a rule opens in the box over the list: the page, the list and an order not saved yet stay as they are
  var ruleList = document.querySelector(".rule-list"), rulePane = document.querySelector(".rule-detail");
  var ruleAsked = 0, ruleUrl = location.href, ruleHeld = null;
  if (ruleForm && location.search.indexOf("id=") < 0) {  // an error or a question: the page of a POST has no id
    ruleUrl = new URL("/rules?id=" + ruleForm.elements.id.value, location.href).href;
  }
  function opensInPlace(a) {
    return !!rulePane && a.matches(".rule-list a.row-open, .rule-detail [data-discard], .rule-detail [data-close-rule]");
  }
  function markChosen(id) {
    ruleList.querySelectorAll("tr[data-id]").forEach(function (tr) {
      var on = tr.dataset.id === id;
      if (id) { tr.classList.toggle("selected", on); }  // the box is closed: the row still shows which rule it was
      if (on) { tr.querySelector(".row-open").setAttribute("aria-current", "true"); }
      else { tr.querySelector(".row-open").removeAttribute("aria-current"); }
    });
    if (!orderForm) { return; }
    var field = orderForm.elements.id;
    if (!field) {
      field = document.createElement("input");
      field.type = "hidden"; field.name = "id";
      orderForm.appendChild(field);
    }
    field.value = id;
    orderForm.querySelector("[data-discard-order]").href = "/rules" + (id ? "?id=" + id : "");
  }
  // the new rule did not come: the page stays with the rule and the order it has
  function keepRule() {
    var was = new URL(ruleUrl).searchParams.get("id") || "";
    markChosen(was);
    if (!was) { ruleList.querySelectorAll("tr.selected").forEach(function (tr) { tr.classList.remove("selected"); }); }
    rulePane.inert = false;
    ruleSaved = ruleHeld;
    if (location.href !== ruleUrl) { history.replaceState({}, "", ruleUrl); }
  }
  function ruleFailed(href, gone) {
    if (!gone) {
      keepRule();
      var note = document.getElementById("rule-failed").content.firstElementChild.cloneNode(true);
      document.body.appendChild(note);
      setTimeout(function () { note.remove(); }, 6000);
      return;
    }
    if (!orderForm || orderForm.classList.contains("hidden")) { location.href = href; return; }
    confirmDialog("", orderForm.dataset.leave, orderForm.dataset.leaveLabel, true).then(function (yes) {
      if (yes) { location.href = href; } else { keepRule(); }
    });
  }
  function openRule(href, keep) {
    var u = new URL(href, location.href), id = u.searchParams.get("id") || "", mine = ++ruleAsked;
    markChosen(id);
    rulePane.inert = true;  // until the new rule is here the buttons would act on the previous one
    if (ruleSaved !== null) { ruleHeld = ruleSaved; }
    ruleSaved = null;  // what was changed is given up already: not asked twice
    if (!id) { closeRule(href, keep); return; }
    var slow = setTimeout(function () { waiting(mine === ruleAsked); }, 300), gone = false;
    fetch("/rules?part=1" + (id ? "&id=" + encodeURIComponent(id) : ""),
      {credentials: "same-origin", signal: AbortSignal.timeout(15000)}).then(function (r) {
      gone = r.redirected || r.status === 404;  // signed out, or deleted meanwhile
      if (gone || !r.ok) { throw new Error(String(r.status)); }
      return r.text();
    }).then(function (html) {
      if (mine !== ruleAsked) { return; }
      rulePane.innerHTML = html;
      rulePane.inert = false;
      rulePane.classList.remove("hidden");
      if (keep) { history.pushState({}, "", href); }
      ruleUrl = href;
      startRule();
      if (!document.querySelector(".modal-overlay:not(.hidden)")) { rulePane.focus({preventScroll: true}); }
    }).catch(function () { if (mine === ruleAsked) { ruleFailed(href, gone); } }).finally(function () {
      clearTimeout(slow);
      if (mine === ruleAsked) { waiting(false); }
    });
  }
  function waiting(on) {
    rulePane.classList.toggle("waiting", on);
    ruleList.classList.toggle("waiting", on);
  }
  function closeRule(href, keep) {
    rulePane.classList.add("hidden");
    waiting(false);
    rulePane.innerHTML = "";
    rulePane.inert = false;
    if (keep) { history.pushState({}, "", href); }
    else { history.replaceState(history.state, "", href); }  // after an error: reload must not send the form again
    ruleUrl = href;
    startRule();
    var row = ruleList.querySelector("tr.selected .row-open");
    if (row) { row.focus({preventScroll: true}); }
  }
  if (rulePane) {
    // Escape closes the box when nothing else is open over the page; before the others hear it
    document.addEventListener("keydown", function (ev) {
      if (ev.key !== "Escape" || document.querySelector(".modal-overlay:not(.hidden), .user-menu-dropdown:not(.hidden)")) { return; }
      if (rulePane.inert) {  // a rule is on its way: it is not wanted any more
        ev.stopPropagation();
        openRule("/rules", !!new URL(location.href).searchParams.get("id"));
        return;
      }
      var x = rulePane.querySelector("[data-close-rule]");
      if (x) { ev.stopPropagation(); x.click(); }  // the same key must not answer the question
    }, true);
    window.addEventListener("pageshow", function () { rulePane.inert = false; });  // "back" may bring the page as it was
    window.addEventListener("popstate", function () {
      var to = location.href;
      if (!ruleDirty()) { openRule(to, false); return; }
      history.pushState({}, "", ruleUrl);
      confirmDialog("", ruleForm.dataset.leave, ruleForm.dataset.leaveLabel, true).then(function (yes) {
        if (yes) { openRule(to, true); }
      });
    });
  }
  document.addEventListener("click", function (ev) {
    var a = ev.target.closest ? ev.target.closest("a[href]") : null;
    if (!a || ev.defaultPrevented || ev.button || ev.ctrlKey || ev.metaKey || ev.shiftKey || a.target ||
        a.hasAttribute("data-keeps-page") || a.getAttribute("href").charAt(0) === "#") { return; }
    var inPlace = opensInPlace(a);
    var q = leaveQuestion(inPlace ? orderForm : null, a);
    if (!q && !inPlace) { return; }
    ev.preventDefault();
    function go() { if (inPlace) { openRule(a.href, a.href !== location.href); } else { location.href = a.href; } }
    if (!q) { go(); return; }
    q = q.dataset;
    confirmDialog("", q.confirm, q.confirmLabel, true).then(function (yes) { if (yes) { go(); } });
  });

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

  // a long menu: the item of this page is in sight
  var here = document.querySelector(".sidebar-nav .nav-item.active");
  if (here) {
    var nav = here.closest(".sidebar-nav"), low = here.getBoundingClientRect().bottom - nav.getBoundingClientRect().bottom;
    if (low > 0) { nav.scrollTop = low + nav.clientHeight / 3; }
  }

  // the menu of the console behind its button (tablet, phone)
  document.addEventListener("click", function (ev) {
    var side = document.body.classList;
    if (ev.target.closest("[data-side-toggle]")) { side.toggle("side-open"); }
    else if (!ev.target.closest(".sidebar")) { side.remove("side-open"); }
  });

  // buttons for the chosen rows work only while a row is chosen
  document.querySelectorAll("form[data-needs-row]").forEach(function (form) {
    var names = form.dataset.needsRow.split(" ");
    function sync() {
      var any = !!form.querySelector("tbody input[type=checkbox]:checked");
      form.querySelectorAll("button[name=action]").forEach(function (b) {
        if (names.indexOf(b.value) >= 0) { b.disabled = !any; }
      });
    }
    form.addEventListener("change", function () { setTimeout(sync, 0); });  // after "select all"
    window.addEventListener("pageshow", sync);
    sync();
  });

  // the list is opened again as it was searched
  try {
    var LIST = "mkmg-list:";
    document.querySelectorAll("a[data-return]").forEach(function (a) {
      a.search = sessionStorage.getItem(LIST + a.pathname) || "";
    });
    if (document.querySelector("[data-list-page]")) { sessionStorage.setItem(LIST + location.pathname, location.search); }
  } catch (e) { /* no storage: the plain list */ }

  document.addEventListener("submit", function (ev) {
    var form = ev.target;
    var tick = form.querySelector("input[data-needed-by]");
    if (tick && !tick.checked && ev.submitter && ev.submitter.value.indexOf(tick.dataset.neededBy) === 0) {
      ev.preventDefault();  // asked before the question, not after it
      tick.setCustomValidity(tick.dataset.message);
      tick.reportValidity();
      ["change", "blur", "keydown"].forEach(function (n) {
        tick.addEventListener(n, function () { tick.setCustomValidity(""); }, {once: true});
      });
      return;
    }
    var btn = ev.submitter || form.querySelector("[data-confirm]");
    if (btn && btn.form && btn.form !== form) { btn = null; }  // a button of another form drawn inside this one
    var src = btn && btn.dataset && btn.dataset.confirm ? btn : (form.dataset.confirm ? form : null);
    if (!src) { src = leaveQuestion(form, null); }
    if (!src || form.dataset.confirmed === "1") { return; }
    ev.preventDefault();
    confirmDialog(src.dataset.confirmTitle || "", src.dataset.confirm, src.dataset.confirmLabel || "OK",
      src.dataset.danger === "1").then(function (yes) {
      if (!yes) {
        if (form.querySelector("[data-autosubmit]")) { form.reset(); }  // the list shows what is in force
        return;
      }
      form.dataset.confirmed = "1";
      saveScroll(form);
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
    if (t.dataset && t.dataset.autosubmit) { t.form.requestSubmit(); }
    if (t.type === "file" && t.closest(".file-pick")) {
      var label = t.closest(".file-pick").querySelector(".file-pick-name");
      if (t.files && t.files.length) { label.textContent = t.files[0].name; }
    }
  });

  // import: the box of a section ticks its rows; a list that changes the page is sent with its button
  function syncSection(id) {
    var head = document.querySelector("[data-tick-section='" + id + "']");
    var rows = Array.prototype.slice.call(document.querySelectorAll("[data-in-section='" + id + "']"));
    if (!head || !rows.length) { return; }
    var on = rows.filter(function (r) { return r.checked; }).length;
    head.checked = on > 0;
    head.indeterminate = on > 0 && on < rows.length;
    head.dataset.partial = head.indeterminate ? "1" : "";
    var count = document.querySelector("[data-section-count='" + id + "']");
    if (count) { count.textContent = on + " / " + rows.length; }
  }
  document.querySelectorAll("[data-tick-section]").forEach(function (h) {
    if (!h.checked) {  // a section that is not ticked imports nothing: its rows show it
      document.querySelectorAll("[data-in-section='" + h.dataset.tickSection + "']").forEach(function (r) {
        r.checked = false;
      });
    }
    syncSection(h.dataset.tickSection);
  });
  document.addEventListener("change", function (ev) {
    var t = ev.target;
    if (!t.dataset) { return; }
    if (t.dataset.tickSection) {
      t.checked = t.checked || t.dataset.partial === "1";  // some of the rows were ticked: tick all
      document.querySelectorAll("[data-in-section='" + t.dataset.tickSection + "']").forEach(function (r) {
        r.checked = t.checked;
      });
      syncSection(t.dataset.tickSection);
    }
    if (t.dataset.inSection) { syncSection(t.dataset.inSection); }
    if (t.dataset.submitWith) { t.form.requestSubmit(document.getElementById(t.dataset.submitWith)); }
  });
  // preview of a letter: a frame that already shows a sandboxed page takes no form any more, so a new one
  document.addEventListener("click", function (ev) {
    var b = ev.target.closest && ev.target.closest("button[data-new-frame]");
    var f = b && document.querySelector("iframe[name='" + b.getAttribute("formtarget") + "']");
    if (!f) { return; }
    var fresh = f.cloneNode(false);
    fresh.removeAttribute("src");
    f.replaceWith(fresh);
  });
  // a link from a letter: the page signs in by itself
  document.querySelectorAll("form[data-send-now]").forEach(function (f) { f.submit(); });

  // the backup before the import runs as a root task: go on by itself when it is ready
  document.querySelectorAll("form[data-wait-for]").forEach(function (f) {
    var timer = setInterval(function () {
      fetch(f.dataset.waitFor, {credentials: "same-origin"}).then(function (r) {
        if (r.redirected || !r.ok) { throw new Error(String(r.status)); }
        return r.json();
      }).then(function (s) {
        if (s.state === "wait") { return; }
        clearInterval(timer);
        if (s.state === "ready") { f.submit(); } else { location.reload(); }
      }).catch(function () { /* the console is busy: ask again */ });
    }, 2000);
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

  // theme for yourself (mk-themes): kept in the browser per user, the console default comes from the server
  document.querySelectorAll("select[data-theme-select]").forEach(function (sel) {
    if (window.mkTheme) { sel.value = window.mkTheme.get(); }
    sel.addEventListener("change", function () { if (window.mkTheme) { window.mkTheme.set(sel.value); } });
  });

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
  function cellKey(cell) {  // a value shown with its unit says its number in data-sort
    return cell.dataset.sort ? [1, parseFloat(cell.dataset.sort)] : sortKey(cell.textContent);
  }
  function compare(a, b) {
    if (a[0] !== b[0]) { return a[0] - b[0]; }
    if (a[1] < b[1]) { return -1; }
    return a[1] > b[1] ? 1 : 0;
  }
  document.querySelectorAll("table.grid:not(.kv):not(.props):not(.list-edit):not(.rule-order)").forEach(function (table) {
    var head = table.tHead ? table.tHead.rows[0] : table.rows[0];
    var body = table.tBodies[0];
    if (!head || !body || body.rows.length < 2) { return; }
    if (!table.tHead && head.cells[0].tagName !== "TH") { return; }  // no headings: the first row is data
    Array.prototype.forEach.call(head.cells, function (th, col) {
      if (!th.textContent.trim() || th.querySelector("input") || th.colSpan > 1) { return; }
      th.classList.add("sortable");
      th.addEventListener("click", function () {
        var asc = !th.classList.contains("sort-asc");
        Array.prototype.forEach.call(head.cells, function (c) { c.classList.remove("sort-asc", "sort-desc"); });
        th.classList.add(asc ? "sort-asc" : "sort-desc");
        var rows = Array.prototype.slice.call(body.rows).filter(function (r) { return r.cells.length > col && !r.classList.contains("row-log"); });
        rows.sort(function (x, y) {
          var d = compare(cellKey(x.cells[col]), cellKey(y.cells[col]));
          return asc ? d : -d;
        });
        rows.forEach(function (r) {
          var log = r.nextElementSibling;  // an opened log stays under its row
          body.appendChild(r);
          if (log && log.classList.contains("row-log")) { body.appendChild(log); }
        });
      });
    });
  });

  // Tracking Center: the log opens under its row, inside the table. "+" opens and closes; a click on
  // the row only opens; several rows may be open; the log is read anew each time.
  function expandRow(tr, open) {
    var body = tr.nextElementSibling;
    if (body && !body.classList.contains("row-log")) { body = null; }
    tr.querySelector(".expand-btn").setAttribute("aria-expanded", open ? "true" : "false");
    if (!open) { if (body) { body.remove(); } return; }
    if (body) { return; }
    body = document.createElement("tr");
    body.className = "row-log";
    var td = document.createElement("td"), box = document.createElement("div");
    td.colSpan = tr.cells.length;
    box.setAttribute("aria-live", "polite");
    function show(id) { box.replaceChildren(document.getElementById(id).content.cloneNode(true)); }
    show("expand-loading");
    td.appendChild(box); body.appendChild(td); tr.after(body);
    fetch(tr.dataset.expand, {credentials: "same-origin"}).then(function (r) {
      // signed out: the answer is the sign-in page, not the log
      if (r.redirected || !(r.ok || r.status === 404)) { throw new Error(String(r.status)); }
      return r.text();
    }).then(function (html) { box.innerHTML = html; }).catch(function () { show("expand-failed"); });
  }
  // a form inside an opened row (the marks): the answer is that row again, the page and its filters stay
  document.addEventListener("submit", function (ev) {
    var f = ev.target.closest("form[data-row-form]"), b = ev.submitter;
    if (!f || !b) { return; }
    ev.preventDefault();
    var box = f.parentElement, data = new URLSearchParams(new FormData(f));
    data.set(b.name, b.value);
    f.querySelectorAll("button").forEach(function (x) { x.disabled = true; });
    fetch(f.action, {method: "POST", body: data, credentials: "same-origin"}).then(function (r) {
      if (!r.ok || !/\/log$/.test(new URL(r.url).pathname)) { throw new Error(String(r.status)); }
      return r.text();
    }).then(function (html) { box.innerHTML = html; }).catch(function () {
      box.replaceChildren(document.getElementById("expand-failed").content.cloneNode(true));
    });
  });
  document.querySelectorAll("tr[data-expand]").forEach(function (tr) {
    tr.addEventListener("click", function (ev) {
      var btn = ev.target.closest(".expand-btn");
      if (btn) { expandRow(tr, btn.getAttribute("aria-expanded") !== "true"); return; }
      if (ev.target.closest("a, button, input, select, label") || String(window.getSelection())) { return; }
      expandRow(tr, true);
    });
  });

  // a list row opens with a click anywhere on it: its .row-open is the link or button that does the work
  function openRow(ev) {
    var tr = ev.target.closest("tr.row-link"), to = tr && tr.querySelector(".row-open");
    if (!to || ev.button > 1 || ev.target.closest("a, button, input, select, textarea, label")) { return; }
    var sel = window.getSelection();
    if (!tr.draggable && !ev.shiftKey && !sel.isCollapsed && sel.containsNode(tr, true)) { return; }  // copying a piece of text
    if (to.href && (ev.button === 1 || ev.ctrlKey || ev.metaKey || ev.shiftKey)) { window.open(to.href, "_blank"); return; }
    if (ev.button === 0) { to.focus({preventScroll: true}); to.click(); }
  }
  document.addEventListener("click", openRow);
  document.addEventListener("auxclick", openRow);
  // the middle button over a list that scrolls would start scrolling instead of a click
  document.addEventListener("mousedown", function (ev) {
    if (ev.button === 1 && !ev.target.closest("a, button, input, select, textarea, label") &&
        ev.target.closest("tr.row-link") && ev.target.closest("tr.row-link").querySelector("a.row-open")) { ev.preventDefault(); }
  });

  // --- settings ------------------------------------------------------------------------
  function dialog(name) { return document.querySelector("[data-dialog='" + name + "']"); }
  var opener = null;  // the focus goes back to it when the window closes
  function closeDialog(d) {
    if (d.classList.contains("hidden")) { return; }
    // the page came back with a refused value in its table: what is in force is asked anew
    if (d.dataset.refused) { location.replace(location.pathname + location.search); return; }
    d.classList.add("hidden");
    if (d.hasAttribute("data-reset")) {  // what was typed and not saved is forgotten
      d.querySelector("form").reset();
      d.querySelectorAll("[data-list-edit] tbody").forEach(function (b) { if (b.was) { b.innerHTML = b.was; } });
    }
    if (opener && opener.isConnected) { opener.focus(); }
    opener = null;
  }
  function openDialog(d) {
    opener = document.activeElement;
    d.querySelectorAll("[data-list-edit] tbody").forEach(function (b) { b.was = b.innerHTML; });
    d.classList.remove("hidden");
    var first = d.querySelector("input:not([type=hidden]):not([disabled]), select");
    if (first) { first.focus(); }
  }
  document.addEventListener("click", function (ev) {
    var c = ev.target.closest("[data-dialog-cancel]");
    if (c) { closeDialog(c.closest(".modal-overlay")); }
  });
  document.addEventListener("keydown", function (ev) {
    if (ev.key === "Escape") {
      if (overlay && !overlay.classList.contains("hidden")) { overlay.querySelector("[data-cancel]").click(); return; }
      document.querySelectorAll(".modal-overlay[data-dialog]").forEach(closeDialog);
    }
  });
  document.addEventListener("submit", function (ev) {
    if (!ev.defaultPrevented) { saveScroll(ev.target); }
  });
  var kept = null;
  try { kept = JSON.parse(sessionStorage.getItem(SCROLL_KEY) || "null"); sessionStorage.removeItem(SCROLL_KEY); }
  catch (e) { kept = null; }
  // an error stays in sight: the page opens at its message, not where the form was
  var failed = document.querySelector("main .flash.err");
  if (failed) {
    failed.scrollIntoView({block: "start"});
  } else if (kept && kept.path === location.pathname && Date.now() - kept.at < 15000) {
    scroller().scrollTop = kept.y;
  } else {
    kept = null;
    // "back" and "reload": the browser puts back only the page, not what scrolls inside it
    var way = performance.getEntriesByType("navigation")[0];
    if (way && way.type !== "navigate" && history.state && history.state.y) { scroller().scrollTop = history.state.y; }
  }
  if (content) {
    var resting = null;
    content.addEventListener("scroll", function () {
      clearTimeout(resting);
      resting = setTimeout(function () {
        history.replaceState(Object.assign({}, history.state, {y: content.scrollTop}), "");
      }, 150);
    }, {passive: true});
    // "back" after a link within the page (a link itself comes here too, with its #)
    window.addEventListener("popstate", function (ev) {
      if (ev.state && ev.state.y !== undefined) { content.scrollTop = ev.state.y; }
      else if (!location.hash) { content.scrollTop = 0; }
    });
    // the keys (Page Down, Space, arrows) scroll what has the focus
    if (document.activeElement === document.body) {
      (rulePane && !rulePane.classList.contains("hidden") ? rulePane : content).focus({preventScroll: true});
    }
  }
  // Mail Filter: the chosen rule stays in view in the list
  var chosenRule = document.querySelector(".rule-list tr.selected");
  if (chosenRule && !kept) { chosenRule.scrollIntoView({block: "nearest"}); }
  if (chosenRule && kept) {  // the page stays where it was, only the list itself scrolls to the rule
    var listBox = chosenRule.closest(".table-wrap");
    listBox.scrollTop = kept.list || 0;
    var a = chosenRule.getBoundingClientRect(), b = listBox.getBoundingClientRect();
    if (a.top < b.top || a.bottom > b.bottom) { listBox.scrollTop += a.top - b.top - b.height / 2; }
  }
  // "Saved" and the like: a notice in the corner that goes away by itself (errors stay on the page)
  document.querySelectorAll("[data-toast]").forEach(function (t) {
    setTimeout(function () { t.classList.add("gone"); }, 3000);
    setTimeout(function () { t.remove(); }, 3600);
    t.addEventListener("click", function () { t.remove(); });
  });
  // a file is sent back and the page stays: the window closes by itself
  document.addEventListener("submit", function (ev) {
    if (!ev.defaultPrevented && ev.target.matches("[data-close-on-send]")) {
      setTimeout(function () { closeDialog(ev.target.closest(".modal-overlay")); ev.target.reset(); }, 0);
    }
  });
  // a button with data-open="<name>" opens the window data-dialog="<name>"
  document.addEventListener("click", function (ev) {
    var b = ev.target.closest("[data-open]");
    if (!b) { return; }
    var d = dialog(b.dataset.open);
    if (d) { ev.preventDefault(); openDialog(d); }
  });
  function selectRow(table, tr) {
    table.querySelectorAll("tbody tr.selected").forEach(function (r) { r.classList.remove("selected"); });
    tr.classList.add("selected");
  }
  // property grid: select a row, Edit (or double click / Enter) opens the window of that value
  document.querySelectorAll("table[data-props]").forEach(function (table) {
    var bar = table.closest(".table-wrap").previousElementSibling;
    var edit = bar && bar.querySelector("[data-prop-edit]");
    function open(tr) { var d = dialog(tr.dataset.key); if (d) { openDialog(d); } }
    table.querySelectorAll("tbody tr").forEach(function (tr) {
      tr.addEventListener("click", function () { selectRow(table, tr); if (edit) { edit.disabled = false; } });
      tr.addEventListener("dblclick", function () { open(tr); });
      // the focus moves into the window: without preventDefault the same key would send its form
      tr.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter" && ev.target === tr) { ev.preventDefault(); tr.click(); open(tr); }
      });
    });
    if (edit) {
      edit.addEventListener("click", function () {
        var tr = table.querySelector("tbody tr.selected");
        if (tr) { open(tr); }
      });
    }
  });
  // list inside a value: one entry per row
  document.addEventListener("click", function (ev) {
    var add = ev.target.closest("[data-row-add]");
    if (add) {
      var body = add.parentNode.querySelector("[data-list-edit] tbody");
      var tpl = body.querySelector("[data-row-template]");
      var row = tpl.cloneNode(true);
      row.classList.remove("hidden"); row.removeAttribute("data-row-template");
      row.querySelector("input").disabled = false;
      body.insertBefore(row, tpl);
      row.querySelector("input").focus();
      return;
    }
    var rm = ev.target.closest("[data-row-remove]");
    if (rm) { rm.closest("tr").remove(); }
  });
  // grid of entries: Create / Edit / Remove
  document.querySelectorAll("[data-list-grid]").forEach(function (box) {
    var key = box.dataset.listGrid;
    var table = box.querySelector("table[data-entries]");
    var d = dialog("grid-" + key);
    var editBtn = box.querySelector("[data-grid-edit]");
    var rmBtn = box.querySelector("[data-grid-remove]");
    var rmForm = document.getElementById("rm-" + key);
    function fill(op, tr) {
      var f = d.querySelector("form");
      f.elements.__op.value = op;
      f.elements.__idx.value = tr ? tr.dataset.idx : "";
      var title = d.querySelector(".modal-title");
      title.textContent = op === "add" ? title.dataset.titleAdd : title.dataset.titleEdit;
      var values = tr ? JSON.parse(tr.dataset.values || "[]") : [];
      for (var i = 0; f.elements["c" + i]; i++) {
        var el = f.elements["c" + i];
        var v = values[i] || "";
        if (el.type === "checkbox") { el.checked = v === "1"; }
        else if (el.tagName === "SELECT" && !v) { el.selectedIndex = 0; } else { el.value = v; }
      }
      openDialog(d);
    }
    table.querySelectorAll("tbody tr[data-idx]").forEach(function (tr) {
      tr.addEventListener("click", function () {
        selectRow(table, tr);
        if (editBtn) { editBtn.disabled = false; }
        if (rmBtn) { rmBtn.disabled = false; rmForm.elements.__idx.value = tr.dataset.idx; }
      });
      tr.addEventListener("dblclick", function () { if (d) { fill("edit", tr); } });
      tr.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter" && ev.target === tr && d) { ev.preventDefault(); tr.click(); fill("edit", tr); }
      });
    });
    var create = box.querySelector("[data-grid-create]");
    if (create) { create.addEventListener("click", function () { fill("add", null); }); }
    if (editBtn) {
      editBtn.addEventListener("click", function () {
        var tr = table.querySelector("tbody tr.selected");
        if (tr) { fill("edit", tr); }
      });
    }
  });

  // rule order (Mail Filter): drag a row or use the arrows, then "Save order" posts the ids top to bottom
  document.querySelectorAll("table[data-reorder]").forEach(function (table) {
    var body = table.tBodies[0];
    var bar = document.getElementById(table.dataset.reorder);
    if (!body || !bar) { return; }
    var dragged = null;
    function changed() {
      Array.prototype.forEach.call(body.rows, function (r, i) {
        var pos = r.querySelector("[data-pos]");
        if (pos) { pos.textContent = String(i + 1); }
      });
      bar.querySelectorAll("input[name='order[]']").forEach(function (x) { x.remove(); });
      Array.prototype.forEach.call(body.rows, function (r) {
        if (!r.dataset.id) { return; }
        var h = document.createElement("input");
        h.type = "hidden"; h.name = "order[]"; h.value = r.dataset.id;
        bar.appendChild(h);
      });
      bar.classList.remove("hidden");
    }
    body.addEventListener("dragstart", function (e) {
      var tr = e.target.closest ? e.target.closest("tr[data-id]") : null;
      if (!tr) { return; }
      dragged = tr; tr.classList.add("dragging");
      e.dataTransfer.effectAllowed = "move";
      e.dataTransfer.setData("text/plain", tr.dataset.id);
    });
    body.addEventListener("dragover", function (e) {
      if (!dragged) { return; }
      e.preventDefault();
      var tr = e.target.closest ? e.target.closest("tr[data-id]") : null;
      if (!tr || tr === dragged) { return; }
      var box = tr.getBoundingClientRect();
      body.insertBefore(dragged, e.clientY > box.top + box.height / 2 ? tr.nextSibling : tr);
    });
    body.addEventListener("drop", function (e) { if (dragged) { e.preventDefault(); } });
    body.addEventListener("dragend", function () {
      if (!dragged) { return; }
      dragged.classList.remove("dragging"); dragged = null;
      changed();
    });
    body.addEventListener("click", function (e) {
      var b = e.target.closest ? e.target.closest("button[data-move]") : null;
      if (!b) { return; }
      var tr = b.closest("tr");
      if (b.dataset.move === "-1" && tr.previousElementSibling) {
        body.insertBefore(tr, tr.previousElementSibling);
      } else if (b.dataset.move === "1" && tr.nextElementSibling) {
        body.insertBefore(tr.nextElementSibling, tr);
      } else { return; }
      changed();
      b.focus();
    });
  });

  // the server console opens in its own window (a second click opens one more)
  document.addEventListener("click", function (ev) {
    var a = ev.target.closest("a[data-window]");
    if (!a) { return; }
    var s = a.dataset.window.split("x");
    if (window.open(a.href, "_blank", "toolbar=no,location=no,status=no,menubar=no,resizable=yes,width=" + s[0] +
        ",height=" + s[1])) { ev.preventDefault(); }
  });

  // Network/Time (ADR-0029): wait for the root service; count down the time left to press "Keep"
  function netState(done) {
    fetch("/config/network/state", {credentials: "same-origin"}).then(function (r) {
      if (r.redirected || !r.ok) { throw new Error(String(r.status)); }
      return r.json();
    }).then(done).catch(function () { /* the network is changing: ask again */ });
  }
  if (document.querySelector("[data-net-wait]")) {
    setInterval(function () {
      netState(function (s) { if (!s.wait) { location.replace("/config/network"); } });
    }, 2000);
  }
  document.querySelectorAll("[data-countdown]").forEach(function (el) {
    var end = Date.now() + Number(el.dataset.countdown) * 1000;
    var id = el.closest("[data-net-pending]").dataset.netPending, asked = 0;
    setInterval(function () {
      var left = Math.max(0, Math.round((end - Date.now()) / 1000));
      el.textContent = Math.floor(left / 60) + ":" + ("0" + left % 60).slice(-2);
      if (left || Date.now() - asked < 3000) { return; }
      asked = Date.now();
      netState(function (s) { if (s.pending !== id) { location.replace("/config/network"); } });
    }, 1000);
  });

  // the console moves to another port (ADR-0032): root needs a few seconds to restart it there
  document.querySelectorAll("[data-goto]").forEach(function (el) {
    setTimeout(function () { location.replace(el.dataset.goto); }, 12000);
  });

  // item editors: show only the value fields of the chosen object type
  function syncType(sel) {
    var box = sel.closest("[data-type-scope]") || sel.closest("form");
    box.querySelectorAll("[data-for-type]").forEach(function (el) {
      var types = el.dataset.forType.split(" ");
      var off = types.indexOf(sel.value) < 0;
      el.classList.toggle("hidden", off);
      el.querySelectorAll("input, select, textarea").forEach(function (c) { c.disabled = off; });
    });
  }
  document.querySelectorAll("[data-copy]").forEach(function (b) {
    b.addEventListener("click", function () {
      var field = document.getElementById(b.dataset.copy);
      function done() { b.textContent = b.dataset.copied; }
      function old() { field.select(); if (document.execCommand("copy")) { done(); } }  // at least it is selected
      if (navigator.clipboard) { navigator.clipboard.writeText(field.value).then(done, old); } else { old(); }
    });
  });
  document.querySelectorAll("select[data-type-select]").forEach(function (sel) {
    syncType(sel);
    sel.addEventListener("change", function () { syncType(sel); });
  });
})();
