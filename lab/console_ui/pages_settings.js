// The pages of the settings, the walls, the own reports and the detections that
// came with the new layout. The fields of a line are explained in pages.js.
"use strict";
const { follow, send, press, then } = require("./pages_office.js");

const ADMIN = "size=41&as=m.okafor", MANY = "size=500&as=m.okafor", FEW = "size=3&as=m.okafor", HOSTILE = ADMIN + "&hostile=1";
const wall = send({ name: "Second screen" });

const SETTINGS = [
  { name: "settings-start", design: "500/settings.html", least: 80, open: MANY, path: "/settings" },
  { name: "settings-start-viewer", open: "size=41&as=l.costa", path: "/settings" },
  { name: "settings-start-few", open: FEW, path: "/settings" },
  { name: "settings-teams", design: "500/teams.html", least: 75, open: MANY, path: "/settings/teams" },
  { name: "settings-teams-few", open: FEW, path: "/settings/teams" },
  { name: "settings-teams-hostile", open: HOSTILE, path: "/settings/teams" },
  { name: "settings-team", design: "500/team.html", least: 85, open: MANY, steps: follow("/settings/teams", "Platform") },
  { name: "settings-team-new", open: ADMIN, path: "/settings/teams/new" },
  { name: "settings-team-error", open: ADMIN, status: 400, steps: then(follow("/settings/teams/new"), send({ tname: "" })) },
  { name: "settings-look", design: "500/look-org.html", least: 85, open: MANY, path: "/settings/appearance" },
  { name: "settings-look-few", open: FEW, path: "/settings/appearance" },
  { name: "settings-reports", design: "500/report-settings.html", least: 75, open: MANY, path: "/settings/reports" },
  { name: "settings-about", design: "500/about.html", least: 60, open: MANY, path: "/settings/about" },
  { name: "settings-about-stale", open: ADMIN + "&stale=1", path: "/settings/about" },
  { name: "settings-about-few", open: FEW, path: "/settings/about" },
  { name: "account-appearance", design: "500/appearance.html", least: 75, open: "size=500&as=j.hale", path: "/account/appearance" },
  { name: "account-appearance-viewer", open: "size=41&as=l.costa", path: "/account/appearance" },
];

const WALLS = [
  { name: "settings-walls", design: "500/walls.html", least: 70, open: MANY, path: "/settings/walls" },
  { name: "settings-walls-few", open: FEW, path: "/settings/walls" },
  { name: "settings-walls-error", open: ADMIN, status: 400, steps: then(follow("/settings/walls"), send({ name: "" })) },
  { name: "settings-wall-made", design: "500/wall-made.html", least: 85, open: ADMIN, steps: then(follow("/settings/walls"), wall) },
  { name: "wall", design: "500/wall.html", least: 90, open: MANY, fold: true, steps: then(follow("/settings/walls"), wall, async (tab) => { await tab.goto((await tab.locator("main code").first().innerText()).trim()); }) },
  { name: "wall-ended", design: "500/wall-ended.html", least: 95, open: "size=41&as=", path: "/wall", status: 401 },
];

const OWN = [
  { name: "own-reports", design: "500/own-reports.html", least: 65, open: MANY, path: "/own-reports" },
  { name: "own-reports-viewer", open: "size=41&as=l.costa", path: "/own-reports" },
  { name: "own-reports-few", open: FEW, path: "/own-reports" },
  { name: "own-reports-nothing", open: ADMIN, path: "/own-reports?q=nothing-has-this-name" },
  { name: "own-report-new", design: "500/own-report-new.html", least: 85, open: MANY, path: "/own-reports/new" },
  { name: "own-report-error", design: "500/own-report-error.html", least: 85, open: ADMIN, status: 400, steps: then(follow("/own-reports/new"), send({ title: "Loader review", url: "nonsense" })) },
  { name: "own-reports-import", design: "500/own-reports-import.html", least: 55, open: ADMIN, path: "/own-reports/import" },
];

const DETECTIONS = [
  { name: "detections-quality", design: "500/quality.html", least: 55, open: "size=500&as=j.hale", path: "/detections/quality" },
  { name: "detections-quality-few", open: "size=3&as=j.hale", path: "/detections/quality" },
  { name: "detections-quality-none", open: "size=none&as=j.hale", path: "/detections/quality" },
  { name: "detections-quality-gaps", open: "size=41&as=j.hale&gaps=1", path: "/detections/quality" },
  { name: "detection-runs", design: "500/detection-cve-2024-6387-runs.html", least: 65, open: "size=500&as=j.hale", path: "/detections/CVE-2024-6387/runs" },
  { name: "detection-runs-unknown", open: "size=500&as=j.hale", path: "/detections/CVE-2025-26465/runs" },
  { name: "detection-runs-version", open: "size=500&as=j.hale", path: "/detections/CVE-2026-115506/runs" },
  { name: "detection-runs-none", open: "size=none&as=j.hale", path: "/detections/CVE-2024-6387/runs" },
  { name: "detection-500", design: "500/detection-cve-2024-6387.html", least: 85, open: "size=500&as=j.hale", path: "/detections/CVE-2024-6387" },
  { name: "detection-runs-hostile", open: "size=41&as=j.hale&hostile=1", path: "/detections/CVE-2024-6387/runs" },
];

module.exports = { MORE: [...SETTINGS, ...WALLS, ...OWN, ...DETECTIONS] };
