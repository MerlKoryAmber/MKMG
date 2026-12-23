// The quarantine as a mailbox (ADR-0036): a message opens beside the list without loading the page anew.
// Without this script every row is a plain link to the same page.
(function () {
  "use strict";
  var box = document.querySelector("[data-mailbox]");
  if (!box) { return; }
  var pane = box.querySelector("[data-reading]"), bulk = document.getElementById("mbx-bulk");
  var phone = window.matchMedia("(max-width: 760px)");
  var list = box.dataset.mailbox, asked = 0;

  function links() { return Array.prototype.slice.call(box.querySelectorAll("a[data-row]")); }
  function pathOf(href) { return new URL(href, location.href).pathname; }
  function ticked() { return box.querySelectorAll(".mbx-check:checked").length; }

  function mark(path) {
    var item = pane.querySelector("[data-item]");
    links().forEach(function (a) {
      var on = pathOf(a.href) === path, li = a.parentNode;
      li.classList.toggle("selected", on);
      if (!on) { a.removeAttribute("aria-current"); return; }
      a.setAttribute("aria-current", "true");
      if (item) { li.classList.toggle("unread", item.dataset.seen !== "1"); }
      li.scrollIntoView({block: "nearest"});
    });
  }
  function put(html) {
    pane.innerHTML = html;
    var view = pane.querySelector("[data-view-new]");  // the switch of the view stands over the list
    box.querySelector("[data-view]").innerHTML = view.innerHTML;
    view.remove();
  }
  function untick() {
    box.querySelectorAll("input[type=checkbox]:checked").forEach(function (c) { if (!pane.contains(c)) { c.checked = false; } });
    if (bulk) { delete bulk.dataset.sent; }
  }
  function show(href, keep) {
    var u = new URL(href, location.href), mine = ++asked;
    u.searchParams.set("part", "1");
    untick();
    pane.inert = true;  // until the new message is here the buttons and the keys would act on the previous one
    fetch(u, {credentials: "same-origin"}).then(function (r) {
      if (r.redirected || !r.ok) { throw new Error(String(r.status)); }  // signed out, or handled meanwhile
      return r.text();
    }).then(function (html) {
      if (mine !== asked) { return; }
      put(html);
      pane.inert = false;
      document.body.classList.add("reading");
      if (keep) { history.pushState({}, "", href); }
      mark(pathOf(href));
    }).catch(function () { if (mine === asked) { location.href = href; } });
  }
  function toList() {
    asked++;
    document.body.classList.remove("reading");
    put(box.querySelector("[data-nothing]").innerHTML);
    pane.inert = false;
    mark("");
  }

  box.addEventListener("click", function (ev) {
    var a = ev.target.closest("a[data-row], a[data-pane], a[data-back]");
    if (!a || ev.button || ev.ctrlKey || ev.metaKey || ev.shiftKey) { return; }
    ev.preventDefault();
    if (a.hasAttribute("data-back")) { history.pushState({}, "", list); toList(); } else { show(a.href, true); }
  });
  window.addEventListener("popstate", function () {
    if (/\/\d+$/.test(location.pathname)) { show(location.href, false); } else { toList(); }
  });

  window.addEventListener("pageshow", function () {
    pane.inert = false;
    box.querySelectorAll("form").forEach(function (f) { delete f.dataset.sent; });
  });  // "back" may bring this page as it was

  // after a message is handled the next one opens; on a phone the list does
  document.addEventListener("submit", function (ev) {
    var form = ev.target;
    if (form !== bulk && !form.matches("[data-item-form]")) { return; }
    if (form.dataset.sent) { ev.preventDefault(); ev.stopImmediatePropagation(); return; }  // the second click of two
    if (!(ev.submitter && ev.submitter.dataset.confirm)) { form.dataset.sent = "1"; }
    if (form !== bulk) { ev.target.elements.go.value = phone.matches ? "" : "next"; }
  }, true);

  document.addEventListener("change", function () {
    var n = box.querySelector("[data-count]");
    if (n) { n.textContent = ticked(); }
    if (bulk) { delete bulk.dataset.sent; }
  });
  document.addEventListener("click", function (ev) {
    box.querySelectorAll("details.mbx-more[open]").forEach(function (d) {
      if (!d.contains(ev.target)) { d.open = false; }
    });
    var side = document.body.classList;
    if (ev.target.closest("[data-side-toggle]")) { side.toggle("side-open"); }
    else if (!ev.target.closest(".sidebar")) { side.remove("side-open"); }
  });

  // the keys of the other gateway; by place, so that they work with the Russian layout too
  var KEYS = {KeyD: "d", KeyW: "w", KeyB: "b", Delete: "delete"};
  document.addEventListener("keydown", function (ev) {
    var t = ev.target;
    if (ev.ctrlKey || ev.altKey || ev.metaKey || document.querySelector(".modal-overlay:not(.hidden)") ||
        t.closest("select, textarea, input:not([type=checkbox])")) { return; }
    if (ev.code === "Escape") {
      box.querySelectorAll("details.mbx-more[open]").forEach(function (d) { d.open = false; });
      return;
    }
    if (ev.code === "ArrowDown" || ev.code === "ArrowUp") {
      var all = links(), at = -1;
      all.forEach(function (a, i) { if (a.parentNode.classList.contains("selected")) { at = i; } });
      var to = all[ev.code === "ArrowDown" ? at + 1 : Math.max(0, at - 1)];
      if (to && !t.closest(".mbx-read")) { ev.preventDefault(); to.focus(); show(to.href, true); }
      return;
    }
    if (!KEYS[ev.code] || ev.repeat || (!ticked() && pane.inert)) { return; }
    var b = (ticked() ? bulk : pane).querySelector("[data-key='" + KEYS[ev.code] + "']");
    if (b) { ev.preventDefault(); b.click(); }
  });
  var open = box.querySelector("li.selected");
  if (open) { open.scrollIntoView({block: "nearest"}); }
})();
