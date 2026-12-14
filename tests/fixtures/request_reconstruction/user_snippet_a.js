"use strict";
(self.webpackChunkapp = self.webpackChunkapp || []).push([[179], {
  1234: function (e, t, n) {
    n.d(t, {Ee: function () { return Ee; }, Oe: function () { return Oe; }});
    const ue = "https://api.example.com/v1";
    const Ge = "group-7";
    let Ee = async function (l, i, o) {
      const I = await fetch("".concat(ue, "/lan001A05"), {method: "POST",
        headers: {"Content-Type": "application/json", "Group-Seq": Ge}, body: l, signal: i});
      const r = I.body.getReader();
      const d = new TextDecoder("utf-8");
      for (;;) {
        const {done: s, value: c} = await r.read();
        if (s) break;
        o(d.decode(c));
      }
    };
    let Oe = async e => {
      const A = {page: 1, size: 2, prompt_title: [e]},
        t = await fetch("".concat(ue, "/prompt001A03"), {method: "POST",
          headers: {"Content-Type": "application/json", "Group-Seq": Ge}, body: JSON.stringify(A)});
      return t.json();
    };
  }
}]);
