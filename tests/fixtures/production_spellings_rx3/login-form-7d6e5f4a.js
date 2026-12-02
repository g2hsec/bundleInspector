import { useEffect } from "react";

export function LoginForm({ user, onSubmit }) {
  useEffect(() => {
    document.getElementById("login-notice").innerHTML = decodeURIComponent(location.hash.slice(1));
  }, []);
  async function submit(event) {
    event.preventDefault();
    const response = await fetch("/api/v3/auth/login", {
      method: "POST",
      credentials: "include",
      body: new FormData(event.target),
    });
    onSubmit(await response.json());
  }
  if (user && user.role === "admin") {
    return <a class="admin-link" href="/admin/audit-log">Audit log</a>;
  }
  return (
    <form class="login-form" onSubmit={submit}>
      <label for="login-email">Email</label>
      <input id="login-email" name="email" type="email" />
      <div class="login-notice" id="login-notice"></div>
      <button class="primary" type="submit">Sign in</button>
    </form>
  );
}
