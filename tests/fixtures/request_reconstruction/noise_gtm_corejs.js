(function(w,d,s,l,i){w[l]=w[l]||[];w[l].push({'gtm.start':new Date().getTime(),event:'gtm.js'});var f=d.getElementsByTagName(s)[0],j=d.createElement(s),dl=l!='dataLayer'?'&l='+l:'';j.async=true;j.src='https://www.googletagmanager.com/gtm.js?id='+i+dl;f.parentNode.insertBefore(j,f);})(window,document,'script','dataLayer','GTM-X');
const ue="https://api.example.com/v1",Ge="group-7";
const Ee=async(l,i)=>{const I=await fetch("".concat(ue,"/lan001A05"),{method:"POST",headers:{"Content-Type":"application/json","Group-Seq":Ge},body:l,signal:i});return I.json()};
const Oe=async e=>{const A={page:1,size:2,prompt_title:[e]},t=await fetch("".concat(ue,"/prompt001A03"),{method:"POST",headers:{"Content-Type":"application/json","Group-Seq":Ge},body:JSON.stringify(A)});return t.json()};
export{Ee,Oe};
