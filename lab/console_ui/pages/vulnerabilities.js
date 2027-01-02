// The dashboard, the area Vulnerabilities and the search. Keys of a fix are made here, because they are the addresses.
"use strict";
const key = (...parts) => "/vulnerabilities/" + Buffer.from(parts.join("|")).toString("base64url");
const KERNEL = key("update", "deb", "debian", "13", "linux"), OPENSSH = key("update", "deb", "debian", "12", "openssh"), REPLICA = key("update", "rpm", "rhel", "9.4", "openssh"), NGINX = key("update", "deb", "debian", "10", "nginx");

const list = [
  { path: "/" }, { path: "/", size: "500" }, { path: "/", size: "1" }, { path: "/", size: "1w" }, { path: "/", size: "3" }, { path: "/", size: "none" }, { path: "/", size: "none", as: "l.costa" }, { path: "/", as: "l.costa", open: { stale: 1, stopped: 1 } }, { path: "/", open: { hostile: 1 } },
  { path: "/vulnerabilities" }, { path: "/vulnerabilities", size: "500" }, { path: "/vulnerabilities?page=3", size: "500" }, { path: "/vulnerabilities", size: "1" }, { path: "/vulnerabilities", size: "1w" }, { path: "/vulnerabilities", size: "none" }, { path: "/vulnerabilities", size: "3" }, { path: "/vulnerabilities", open: { hostile: 1 } },
  { path: "/vulnerabilities?st=accepted&st=false_alarm&st=fixed" }, { path: "/vulnerabilities?sev=high&ans=yes&who=nobody&more=late&owner=Web" }, { path: "/vulnerabilities?q=nothing-has-this-name" }, { path: "/vulnerabilities?kind=waits", size: "500" },
  { path: KERNEL, size: "1" }, { path: KERNEL + "?sev=critical&page=3", size: "1" }, { path: KERNEL + "?in=nothing-like-it", size: "1" }, { path: KERNEL, size: "1w" }, { path: OPENSSH }, { path: OPENSSH, as: "l.costa" }, { path: OPENSSH, open: { hostile: 1 } }, { path: OPENSSH, size: "500" }, { path: OPENSSH + "?machines=3", size: "500" },
  { path: OPENSSH + "?ask=accepted" }, { path: OPENSSH + "?ask=accepted", as: "l.costa" }, { path: OPENSSH + "?ask=false_alarm" }, { path: REPLICA }, { path: NGINX },
  { name: "scanning", path: KERNEL, size: "1", open: { pace: "1h" }, steps: (tab) => press(tab, ".todo .btn.main") }, { name: "still", path: KERNEL, size: "1", open: { pace: "1ms" }, steps: async (tab) => { await press(tab, ".todo .btn.main"); await tab.waitForTimeout(400); await tab.reload(); } },
  { path: "/cve/CVE-2024-6387" }, { path: "/cve/CVE-2024-6387", size: "500" }, { path: "/cve/CVE-2024-6387?show=clear", size: "500" }, { path: "/cve/CVE-2026-199999" }, { path: "/cve/CVE-2026-53266", size: "1" },
  { path: "/search" }, { path: "/search?q=openssh" }, { path: "/search?q=22" }, { path: "/search?q=nothing-like-it" }, { path: "/search?q=settings", as: "m.okafor" },
  { path: "/nothing/here", status: 404 }, { path: "/settings/audit", status: 403 },
];

async function press(tab, selector) { await Promise.all([tab.waitForNavigation({ waitUntil: "load" }), tab.click(selector)]); }

module.exports = list;
Object.defineProperty(module.exports, "press", { value: press, enumerable: false });
Object.defineProperty(module.exports, "keys", { value: { KERNEL, OPENSSH, REPLICA, NGINX }, enumerable: false });
