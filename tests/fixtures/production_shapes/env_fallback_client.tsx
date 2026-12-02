import axios from "axios";
const client = axios.create({ baseURL: process.env.REACT_APP_API_URL ?? "https://api.dunder-mifflin.com" });
export async function promote(userId: string, role: "admin" | "user"): Promise<void> {
  await client.post<void>(`/admin/users/${userId}/role`, { role });
}
export async function audit(id: number) {
  const res = await client.get<{ ok: boolean }>(`/audit/logs/${id}`, { params: { verbose: true } });
  return res.data;
}
export const Comp = ({ html }: { html: string }) => <div dangerouslySetInnerHTML={{ __html: html }} />;
