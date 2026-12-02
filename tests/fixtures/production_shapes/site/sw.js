self.addEventListener("fetch",function(e){if(e.request.url.indexOf("/api/v1/offline-sync")>-1){}});fetch("/api/v1/sw/register",{method:"POST"});
