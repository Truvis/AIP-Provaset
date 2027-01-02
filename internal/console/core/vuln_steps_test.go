package core

// StepOf lets a test split a decision that is smaller than one real step.
func (s *VulnService) StepOf(n int) { s.step = n }
