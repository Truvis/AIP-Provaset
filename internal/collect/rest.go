package collect

import (
	"context"
	"time"
)

// Rest follows work (docs/SCAN_CONTROL.md section 5.3). A machine that answers
// slowly is a busy one, and it gets a longer pause without anybody having to look
// at its load. The time is measured here and has the way over the line in it, so a
// slow line rests longer than it had to.

// defaultMaxRest is the longest pause between two commands.
const defaultMaxRest = time.Second

func (o OpenOptions) maxRest() time.Duration {
	if o.Rest == 0 {
		return defaultMaxRest
	}
	return max(o.Rest, 0)
}

// worked notes that a command has just ended, and how long it took.
func (s *sshTransport) worked(took time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next = time.Now().Add(min(took*7/3, s.maxRest))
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
