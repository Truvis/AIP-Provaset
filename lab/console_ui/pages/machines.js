// Machines, with adding one. Every page here still has the content of before the design: take "old" away as soon as it is built.
"use strict";
module.exports = ["/machines", "/machines/new", "/machines/import", "/machines/change", "/machines?group=owner", "/machines?q=web-0"].map((path) => ({ path, old: true })).concat([{ path: "/machines", size: "none", old: true }, { path: "/machines", size: "500", old: true }, { path: "/machines", as: "l.costa", old: true }]);
