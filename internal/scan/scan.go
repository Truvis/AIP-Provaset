// Package scan orchestrates a scan: plan the fact requests for the loaded
// detections, collect facts from each target, evaluate every detection, run
// probes against http targets and assemble the report.
//
// It is the only package that imports the other internal packages. It wires
// them together like this:
//
//	validator := func(raw []byte) (*model.Detection, []model.Issue) {
//		det, issues := eval.Lint(raw)
//		if det != nil {
//			issues = append(issues, probe.Lint(det)...)
//		}
//		return det, issues
//	}
//	set, err := content.Pull(ctx, content.PullOptions{Validate: validator, SelfTest: eval.RunTests, ...})
//	t, err := collect.Open(target, collect.OpenOptions{...})
//	facts, err := collect.Collect(ctx, t, requests)
//	finding, err := eval.Evaluate(det, facts, eval.Options{Strict: strict || set.Stale, ContentExpired: set.Stale})
//	findings, err := probe.Run(ctx, baseURL, det, probe.Options{Compare: vercmp.Compare})
//	report.WriteJSON(w, rep)
//
// This file is a placeholder. The integrator writes the package.
package scan

import "vscan/internal/model"

// Version returns the scanner version.
func Version() string { return model.EngineVersion }
