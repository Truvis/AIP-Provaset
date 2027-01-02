// Reports, with its plans, templates, made reports and brands. The ids are those of the sample, which follow from a name.
"use strict";
const { createHash } = require("crypto");
const { keys } = require("./vulnerabilities.js");

const id = (kind, name) => {
  const letters = "abcdefghijklmnopqrstuvwxyz234567", bits = [...createHash("sha256").update(`${kind}/${name}`).digest()].map((b) => b.toString(2).padStart(8, "0")).join("");
  return bits.match(/.{5}/g).slice(0, 26).map((b) => letters[parseInt(b, 2)]).join("");
};
const report = (title, day, owner = "") => "/reports/" + id("report", `${title}${day}/${owner}`);
const MADE = report("Management summary", "2026-12-25"), RUN = report("Fixes by owner", "2026-12-21", "Workplace"), OLD = report("What to install, and where", "2026-11-18"), PACK = report("Evidence of the quarter", "2026-10-01"), FAILED = report("Everything about the edge machines", "2026-12-23"), BUSY = report("Work list, Web", "2026-12-25");
const PLAN = "/reports/plans/" + id("plan", "Fixes by owner"), TEMPLATE = id("template", "Fixes for an owner"), BRAND = "/settings/reports/brands/" + id("brand", "Fennmark");
const more = (tab) => tab.evaluate(() => document.querySelectorAll("details").forEach((d) => { d.open = true; }));

const list = [
  { path: "/reports" }, { path: "/reports", size: "500" }, { path: "/reports", size: "1" }, { path: "/reports", size: "1w" }, { path: "/reports", size: "3" }, { path: "/reports", size: "none" }, { path: "/reports", size: "none", as: "l.costa" }, { path: "/reports", as: "l.costa" }, { path: "/reports", open: { hostile: 1 } },
  { path: "/reports?type=work" }, { path: "/reports?type=work&file=txt" }, { path: "/reports?type=work", open: { hostile: 1 } }, { path: "/reports?type=machine&file=docx" }, { path: "/reports?type=machine", size: "1" }, { path: "/reports?type=proof&time=quarter" }, { path: "/reports?type=data" }, { path: "/reports?type=data", open: { hostile: 1 } }, { path: "/reports?type=data&file=csv", size: "500" }, { path: "/reports?type=data&file=pdf&attacked=1&sev=high" },
  { path: "/reports?type=cve&for=CVE-2024-6387" }, { path: `/reports?type=vulnerability&for=${keys.OPENSSH.split("/").pop()}` }, { path: `/reports?type=template:${TEMPLATE}` }, { path: "/reports?type=management&of=management", status: 422 },
  { path: "/reports?type=work&on=each" }, { path: "/reports?type=data&on=owner:Web&attacked=1&late=1&kind=update&ans=yes" }, { path: "/reports?type=proof&time=90" }, { path: "/reports?type=data&of=data&part=scans&part=checks&file=pdf" }, { path: "/reports?q=summary" }, { path: `/reports?type=plan:${id("plan", "Fixes by owner")}&edit=${id("plan", "Fixes by owner")}&when=daily&at=07:30` },
  { path: MADE }, { path: MADE, as: "l.costa" }, { path: MADE, open: { hostile: 1 } }, { path: RUN }, { path: OLD }, { path: PACK }, { path: FAILED }, { path: BUSY }, { name: "delete", path: MADE, steps: more },
  { path: "/reports/plans/new" }, { path: "/reports/plans/new", size: "3" }, { path: PLAN }, { name: "more", path: PLAN, as: "m.okafor", steps: more }, { path: PLAN, open: { hostile: 1 } },
  { path: "/reports/templates/new?type=work" }, { path: `/reports/templates/${TEMPLATE}` },
  { path: "/settings/reports/brands" }, { path: "/settings/reports/brands", as: "m.okafor" }, { path: "/settings/reports/brands", size: "none" , as: "m.okafor" }, { path: "/settings/reports/brands", open: { hostile: 1 } }, { path: "/settings/reports/brands/new" }, { name: "more", path: BRAND, steps: more },
];

module.exports = list;
Object.defineProperty(module.exports, "named", { value: { MADE, RUN, OLD, FAILED, BUSY, PLAN, TEMPLATE, BRAND }, enumerable: false });
