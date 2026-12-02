fetch("/api/v1/admin/users").then(function(r){return r.json()}).then(function(d){document.getElementById("admins").textContent=d.length});
