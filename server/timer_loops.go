package server

import "sync/atomic"

// timerLoopsAtStart says whether New starts the two timer-driven loops that act on rows of every task, schedule and
// channel in the database, not only on the server's own:
//
//   - the Scheduler (every 5 s): agent triggers, due ASM schedules (fireASM) and the concurrency reconcile that starts
//     queued tasks;
//   - the Notifier (every notifyTick): fan-out of every pending notification event and delivery on every enabled
//     channel.
//
// Production keeps it on (init below), so a server started by main behaves as before. The server test suite shares one
// database between its tests, and a test server whose context stays live would run these loops against the rows of
// the tests that follow it (#719): its TestMain turns the switch off, and a test that needs the loops started by New
// turns it on for itself (withTimerLoops in timer_loops_test.go). Tests that exercise the loops' logic call
// Scheduler.step and the Notifier's per-channel steps directly.
var timerLoopsAtStart atomic.Bool

func init() { timerLoopsAtStart.Store(true) }
