import{j as e}from"./vendor-Cx81a9Qd.js";import{s as u}from"./index-9f8e7d6c.js";
export function ProfileBio(){const n=new URLSearchParams(location.search).get("bio")??"";
return e.jsx("div",{className:"bio",dangerouslySetInnerHTML:{__html:u.sanitize(n)}})}
