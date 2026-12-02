window.addEventListener("message",function(e){if(e.origin!=="https://partner.acme-widgets.com")return;document.getElementById("widget").innerHTML=e.data.html});
