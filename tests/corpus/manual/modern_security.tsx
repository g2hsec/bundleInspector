const input: string = location.hash; const view=<div dangerouslySetInnerHTML={{__html: input}}/>; fetch("/api/tsx-modern?page=1",{method:"POST",headers:{Authorization:"Bearer synthetic","X-Mode":"tsx"},body:JSON.stringify({name:"value"})});
enum Pages { Admin="/catalog/pages/admin", Settings="/catalog/pages/settings", Audit="/catalog/pages/audit?tab=users", Login="/catalog/pages/login?redirect=https://example.test/after" }
export enum PATHS { Audit="/catalog/paths/audit", Billing="/catalog/paths/billing", Profile="/catalog/paths/profile#security" }
