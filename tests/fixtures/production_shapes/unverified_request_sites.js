var x=new XMLHttpRequest;x.open("PUT","/api/internal/settings",!0);x.setRequestHeader("X-CSRF-Token",window.csrf);x.send(JSON.stringify({a:1}));
navigator.sendBeacon("/analytics/collect",JSON.stringify({ev:"view"}));
with(window.__cfg){fetch("/api/v1/reports/export",{method:"POST"})}
