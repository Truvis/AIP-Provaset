package core

// LabelledActions lists the actions that have a name for people.
func LabelledActions() []Action {
	var out []Action
	for a := range actionLabels {
		out = append(out, a)
	}
	return out
}

// SetMachinePart lowers how many machines one transaction changes.
func SetMachinePart(n int) (restore func()) {
	old := machinePart
	machinePart = n
	return func() { machinePart = old }
}

// Round runs one round of the worker.
var Round = (*HostKeyWorker).round
