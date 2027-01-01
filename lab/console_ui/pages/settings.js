// Settings, the own account, the pages before the sign-in and the first start. Every page here still has the content of before the design: take
// "old" away as soon as it is built.
"use strict";
const admin = ["/settings", "/settings/discovery", "/settings/logins", "/settings/logins/new", "/settings/logins/refused", "/settings/logins/host-keys", "/settings/users", "/settings/users/new", "/settings/teams", "/settings/teams/new", "/settings/content", "/settings/content/checks", "/settings/content/checks/CVE-2024-6387",
  "/settings/content/checks/quality", "/settings/content/sources", "/settings/content/links", "/settings/due-dates", "/settings/notifications", "/settings/notifications/new?kind=smtp", "/settings/reports", "/settings/reports/brands", "/settings/api", "/settings/api/screens", "/settings/appearance", "/settings/audit", "/settings/about", "/account"];
module.exports = admin.map((path) => ({ path, as: "m.okafor", old: true })).concat([{ path: "/login", as: "", old: true }, { path: "/setup", size: "setup", as: "", old: true }, { path: "/wall", as: "", old: true, status: 401 }]);
