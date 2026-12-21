export function isAdminRole(role: string): boolean {
  return (role || "").toLowerCase().includes("admin");
}

export function isSuperAdminRole(role: string): boolean {
  const normalized = (role || "").toLowerCase();
  return normalized === "super admin" || normalized === "superadmin" || normalized === "super_admin";
}

export function hasManageAutomationPermission(role: string): boolean {
  return isAdminRole(role);
}

export function canAccessNavItem(href: string, role: string): boolean {
  if (href === "/cloud-accounts") return isAdminRole(role);
  if (href === "/automation") return hasManageAutomationPermission(role);
  if (href === "/admin") return isSuperAdminRole(role);
  return true;
}
