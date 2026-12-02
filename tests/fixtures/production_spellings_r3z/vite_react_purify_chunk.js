import{j as e}from"./vendor-Cx81a9Qd.js";import{p as d}from"./purify.es-BfJn3nOx.js";
export function ProfileBio(){const n=new URLSearchParams(location.search).get("bio")??"";
return e.jsx("div",{className:"bio",dangerouslySetInnerHTML:{__html:d.sanitize(n)}})}
