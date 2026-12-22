// MK MG server console (ADR-0030): xterm.js in its own window, a WebSocket to the console service.
(function () {
  "use strict";
  var box = document.getElementById("terminal"), end = document.getElementById("terminal-end");
  var reasons = JSON.parse(box.dataset.reasons);
  var term = new Terminal({cursorBlink: true, fontSize: 14, scrollback: 5000,
    fontFamily: "Consolas, 'DejaVu Sans Mono', Menlo, monospace", theme: {background: "#0b0f16"}});
  var fit = new FitAddon.FitAddon(), ws = null;
  term.loadAddon(fit);
  term.open(box);
  fit.fit();

  function send(msg) { if (ws && ws.readyState === 1) { ws.send(JSON.stringify(msg)); } }
  term.onData(function (d) { send({d: d}); });
  term.onResize(function (s) { send({r: [s.rows, s.cols]}); });
  window.addEventListener("resize", function () { fit.fit(); });

  function stop(text) {
    ws = null;
    end.querySelector("span").textContent = text;
    end.hidden = false;
    end.querySelector("button").focus();
  }
  function start() {
    end.hidden = true;
    fetch("/admin/terminal/ticket", {method: "POST", credentials: "same-origin",
      body: new URLSearchParams({csrf: box.dataset.csrf})}).then(function (r) {
      if (r.redirected) { throw new Error("signout"); }
      return r.json().catch(function () { throw new Error("signout"); });
    }).then(function (got) {
      if (!got.ticket) { throw new Error(got.error || "signout"); }
      var s = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") + location.host +
        "/admin/terminal/ws");
      s.binaryType = "arraybuffer";
      s.onopen = function () {
        ws = s;
        s.send(JSON.stringify({ticket: got.ticket, rows: term.rows, cols: term.cols}));
        term.focus();
      };
      s.onmessage = function (ev) { term.write(new Uint8Array(ev.data)); };
      s.onclose = function (ev) { stop(reasons[ev.reason] || box.dataset.lost); };
    }).catch(function (e) { stop(reasons[e.message] || box.dataset.lost); });
  }
  end.querySelector("button").addEventListener("click", function () { term.reset(); start(); });
  start();
})();
