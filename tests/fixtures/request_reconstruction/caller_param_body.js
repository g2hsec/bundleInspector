// F02-7 §12.2.4: a request body that is a parameter of the enclosing function.
const base = "https://api.example.com";
function send(payload) {
  return fetch(base + "/submit", {method: "POST", headers: {"Content-Type": "application/json"}, body: payload});
}
send(JSON.stringify({id: 1}));
send("plain");
export function lonely(l) {
  return fetch(base + "/lonely", {method: "POST", body: l});
}
