// F02-7 §12.2: request body and header restoration forms.
const token = "t-1";
const extra = {trace: "on"};
export function opaque(fd) {
  return fetch("https://api.example.com/opaque", {method: "POST", headers: {"X-A": "1"}, body: fd});
}
const A = {page: 1, size: 2, tags: ["x", undefined, function () {}], skip: undefined, nested: {deep: true}};
fetch("https://api.example.com/json", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(A)});
const key = "dyn";
fetch("https://api.example.com/spread", {method: "POST", body: JSON.stringify({...extra, ...unknownObj, [key]: 1, [other]: 2, k: "v"})});
const params = new URLSearchParams({a: "1"});
params.append("b", window.userValue);
fetch("https://api.example.com/form-url", {method: "POST", body: params});
const fd = new FormData();
fd.append("file", blob);
fd.append("name", "n");
fetch("https://api.example.com/upload", {method: "POST", body: fd});
axios.post("https://api.example.com/axios", {sku: "S1", qty: 2}, {headers: {"X-Auth-Token": token}, params: {dryRun: true}});
const x = new XMLHttpRequest();
x.open("PUT", "https://api.example.com/xhr");
x.setRequestHeader("X-Token", token);
x.send("raw=" + token);
function a() {
  const Ge = "group-7";
  return fetch("https://api.example.com/scope-a", {headers: {"Group-Seq": Ge}});
}
function b() {
  const Ge = "other-9";
  return fetch("https://api.example.com/scope-b", {headers: {"Group-Seq": Ge}});
}
a();
b();
