// The left menu: its sections fold; what is folded is kept in the browser for each user, as the theme is.
(function () {
  "use strict";
  var KEY = "mkmg-nav:" + (document.documentElement.dataset.user || "");
  var folded = [];
  try { folded = JSON.parse(localStorage.getItem(KEY) || "[]"); } catch (e) { /* no storage: all open */ }
  if (!Array.isArray(folded)) { folded = []; }
  document.querySelectorAll(".sidebar .nav-group").forEach(function (group) {
    var button = group.querySelector(".nav-fold"), id = group.dataset.nav;
    if (!button) { return; }
    function show() {
      var off = folded.indexOf(id) >= 0;
      group.classList.toggle("folded", off);
      button.setAttribute("aria-expanded", off ? "false" : "true");
    }
    function turn() {
      // another tab may have folded something meanwhile
      try { folded = JSON.parse(localStorage.getItem(KEY) || "[]"); } catch (e) { /* as it was on this page */ }
      if (!Array.isArray(folded)) { folded = []; }
      var off = !group.classList.contains("folded");
      folded = folded.filter(function (x) { return x !== id; }).concat(off ? [id] : []);
      try { localStorage.setItem(KEY, JSON.stringify(folded)); } catch (e) { /* for this page only */ }
      show();
    }
    button.addEventListener("click", turn);
    var name = group.querySelector(".nav-item.heading");  // not a page of its own: the name folds too
    if (name) { name.addEventListener("click", turn); }
    show();
  });
})();
