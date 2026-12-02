const API_BASE="/api/v1";
function authHeaders(){const t=localStorage.getItem("access_token");return t?{Authorization:"Bearer "+t}:{}}
export async function loadProfile(){const r=await fetch(API_BASE+"/me",{headers:authHeaders()});return r.json()}
export async function saveProfile(p){return fetch(API_BASE+"/me",{method:"PUT",headers:{...authHeaders(),"Content-Type":"application/json"},body:JSON.stringify(p)})}
export function renderName(p){document.getElementById("display-name").textContent=p.name}
window.__profile={loadProfile,saveProfile,renderName};
export const PROFILE_VERSION=3;
