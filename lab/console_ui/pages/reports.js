// Reports, with templates and plans. Every page here still has the content of before the design: take "old" away as soon as it is built.
"use strict";
module.exports = ["/reports", "/reports/new", "/reports/new?type=remediation&scope=each&when=plan", "/reports/plans", "/reports/templates", "/reports/builder", "/reports/basket"].map((path) => ({ path, old: true }));
