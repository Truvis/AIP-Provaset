// Scans, with plans, logs and the stop. Every page here still has the content of before the design: take "old" away as soon as it is built.
"use strict";
module.exports = ["/scans", "/scans/new", "/scans/plans", "/scans/plans/new", "/stop", "/settings/logs", "/settings/logs?group=cause"].map((path) => ({ path, old: true })).concat([{ path: "/settings/logs/console", as: "m.okafor", old: true }]);
