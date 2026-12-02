export function uploadAvatar(formData) {
  return fetch("/api/v2/users/me/avatar", { method: "POST", body: formData });
}
export function replaceDoc(id, blob) {
  return fetch("/api/v2/docs/" + id, { method: "PUT", body: blob });
}
export function saveAttachment(id, headers, payload) {
  return fetch(`/api/v2/attachments/${id}`, { method: "PATCH", headers: headers, body: payload.data });
}
export function sendWithMethod(method, body) {
  return fetch("/api/v2/dynamic", { method: method, body: body });
}
export function sendWithOverrides(overrides) {
  return fetch("/api/v2/overridable", { method: "DELETE", ...overrides });
}
