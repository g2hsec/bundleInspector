"use strict";
(self.webpackChunkapp = self.webpackChunkapp || []).push([[412], {
  1234: function (e, A, t) {
    var ue = t(5678).Z.API_BASE_URL, Ge = t(5678).Z.GROUP_SEQ;
    var Ee = async function (l, i) {
      const I = await fetch("".concat(ue, "/lan001A05"), {method: "POST",
        headers: {"Content-Type": "application/json", "Group-Seq": Ge}, body: l, signal: i});
      return I;
    };
    A.default = Ee;
  }
}]);
