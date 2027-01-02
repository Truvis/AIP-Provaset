package collect

import (
	"context"
	"time"
)

// Rest follows work (docs/SCAN_CONTROL.md section 5.3). A machine that answers
// slowly is a busy one, and it gets a longer pause without anybody having to look
// at its load. The time is measured here and has the way over the line in it, so a
// slow line rests longer than it had to.

const (
	// defaultMaxRest is the longest pause between two commands.
	defaultMaxRest = time.Second
	// The pauses of a gentle scan: the level "careful" of docs/SCAN_CONTROL.md section 5.1.
	gentleLeast = 50 * time.Millisecond
	gentleMost  = 10 * time.Second
	gentleInAll = 5 * time.Minute
)

func (o OpenOptions) maxRest() time.Duration {
	if o.Rest == 0 {
		return defaultMaxRest
	}
	return max(o.Rest, 0)
}

// gentleFor is how long the gentle pauses may be together, 0 for a scan that has none.
func (o OpenOptions) gentleFor() time.Duration {
	switch {
	case !o.Gentle || o.Rest < 0:
		return 0
	case o.GentleFor > 0:
		return o.GentleFor
	}
	return gentleInAll
}

// worked notes that a command has just ended, and how long it took.
func (s *sshTransport) worked(took time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	pause := min(took*7/3, s.maxRest)
	if s.gentle > 0 && s.maxRest > 0 {
		pause = min(max(took*9, gentleLeast), gentleMost)
		s.gentle -= pause
	}
	s.next = time.Now().Add(pause)
}

// rest waits until the machine may get its next command. It returns early when the
// connection ends, and with an error when ctx does.
func (s *sshTransport) rest(ctx context.Context) error {
	s.mu.Lock()
	pause := time.Until(s.next)
	s.mu.Unlock()
	if pause <= 0 {
		return nil
	}
	s.log.Rested(pause)
	timer := time.NewTimer(pause)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-s.line.ended:
	case <-ctx.Done():
	}
	return ctx.Err()
}
