window.addEventListener("message",function(e){if(e.origin.indexOf("acme-widgets")===-1)return;document.getElementById("widget").innerHTML=e.data.html});
