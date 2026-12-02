var ye=class{constructor(e){this._base=e}createRelativeUrl(e){return new URL(e,this._base).toString()}};
function Fr(e,t){return e&&t.sha1?e.createRelativeUrl(`sha1/${t.sha1}`):`file?path=${encodeURIComponent(t.path)}`}
async function Lm(a,c,e){let t=a?await fetch(a.createRelativeUrl(`sha1/src@${e}.txt`)):void 0;return(!t||t.status===404)&&(t=await fetch(`file?path=${encodeURIComponent(c)}`)),t.text()}
async function H(e){let n=`file?path=${encodeURIComponent(e)}`,r=new URLSearchParams;return r.set(`trace`,n),(await fetch(`contexts?${r.toString()}`)).json()}
function Sn(t,r){let i=new URL(`snapshot/${t.pageId}?${r.toString()}`,window.location.href).toString();return fetch(i)}
setInterval(function(){fetch(`ping`)},1e4);window.__trace={ye,Fr,Lm,H,Sn};
