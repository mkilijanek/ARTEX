package sandbox

import (
	"syscall"
	"testing"
	"time"
)

// #940: one empty scan of /proc proves nothing. A chain that forks and lets the parent exit can be missed by a walk
// (the listed pid is gone, the child is not in the list), so the rounds never stop at an empty scan.

func TestKillTaskRoundsDoesNotStopAtAnEmptyScan(t *testing.T) {
	scans, killed := 0, false
	scan := func() ([]int, error) {
		scans++
		if scans == 1 || killed { // the first walk misses the chain
			return nil, nil
		}
		return []int{7}, nil
	}
	signal := func(_ int, sig syscall.Signal) error {
		killed = killed || sig == syscall.SIGKILL
		return nil
	}
	left, err := KillTaskRounds(scan, signal, KillTaskOptions{Grace: time.Millisecond, Poll: time.Millisecond, Rounds: 5})
	if err != nil || left != 0 || !killed {
		t.Fatalf("left %d err %v, killed %v after %d scans: a process the first scan missed must still be ended", left, err, killed, scans)
	}
}

// A process seen by only one of the two final scans is not a stable "none": it is counted as left.
func TestKillTaskRoundsWantsAStableDoubleScan(t *testing.T) {
	for _, parity := range []int{0, 1} {
		scans := 0
		scan := func() ([]int, error) {
			scans++
			if scans > 1 && scans%2 == parity {
				return []int{7}, nil
			}
			return nil, nil
		}
		left, err := KillTaskRounds(scan, func(int, syscall.Signal) error { return nil }, KillTaskOptions{Grace: time.Millisecond, Poll: time.Millisecond, Rounds: 5})
		if err != nil || left != 1 {
			t.Errorf("parity %d: left %d err %v after %d scans, want 1 left", parity, left, err, scans)
		}
	}
}
