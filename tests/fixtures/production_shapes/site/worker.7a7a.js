self.onmessage=function(e){fetch("/api/v1/worker/compute",{method:"POST",body:e.data})};
