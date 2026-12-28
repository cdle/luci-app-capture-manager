package main

import (
	"testing"
	"time"
)

func TestGuardTrackerFailOpenSemantics(t *testing.T) {
	start := time.Unix(100, 0)
	tracker := guardTracker{cleaned: true}
	step := func(offset time.Duration, pid int, stamp time.Time, present, alive bool) bool {
		now := start.Add(offset)
		return tracker.step(now, pid, stamp, present, alive)
	}
	if step(0, 0, time.Time{}, false, false) {
		t.Fatal("startup repeated cleanup")
	}
	// A live process with a fresh heartbeat arms the watchdog without cleanup.
	if step(25*time.Millisecond, 42, start.Add(25*time.Millisecond), true, true) {
		t.Fatal("healthy heartbeat triggered cleanup")
	}
	// A single stale sample (or a short hiccup) must not tear down the table.
	oldStamp := start.Add(100 * time.Millisecond)
	firstTick := 3 * time.Second
	if step(firstTick, 42, oldStamp, true, true) {
		t.Fatal("single stale sample triggered cleanup")
	}
	cleanOffset := time.Duration(0)
	for offset := firstTick + guardInterval; offset <= firstTick+guardStaleGrace+200*time.Millisecond; offset += guardInterval {
		if step(offset, 42, oldStamp, true, true) {
			cleanOffset = offset
			break
		}
	}
	if cleanOffset == 0 {
		t.Fatal("persistently stale live process did not trigger cleanup")
	}
	if cleanOffset < firstTick+guardStaleGrace || cleanOffset > firstTick+guardStaleGrace+100*time.Millisecond {
		t.Fatalf("unexpected stale cleanup delay: %s", cleanOffset-firstTick)
	}
	next := cleanOffset + guardInterval
	if step(next, 42, oldStamp, true, true) {
		t.Fatal("watchdog cleaned repeatedly while still stale")
	}
	// A fresh heartbeat re-arms the watchdog after recovery.
	next += guardInterval
	if step(next, 42, start.Add(next), true, true) {
		t.Fatal("recovered heartbeat triggered cleanup")
	}
	// A dead process triggers immediate cleanup, even before stale grace.
	next += guardInterval
	if !step(next, 42, start.Add(next-guardInterval), true, false) {
		t.Fatal("dead process did not trigger immediate cleanup")
	}
}

func TestGuardTrackerToleratesSchedulingPause(t *testing.T) {
	start := time.Unix(200, 0)
	tracker := guardTracker{cleaned: true}
	tracker.step(start, 77, start, true, true)
	// Neither process was scheduled for several seconds. On resume the old
	// stamp is stale, but the pause itself must start a fresh grace window.
	resume := start.Add(5 * time.Second)
	if tracker.step(resume, 77, start, true, true) {
		t.Fatal("scheduling pause triggered cleanup")
	}
	if tracker.step(resume.Add(200*time.Millisecond), 77, start, true, true) {
		t.Fatal("cleanup fired before fresh heartbeat could be written")
	}
	if tracker.step(resume.Add(250*time.Millisecond), 77, resume.Add(250*time.Millisecond), true, true) {
		t.Fatal("heartbeat recovery after pause triggered cleanup")
	}
}

func TestGuardTrackerHandlesPIDReplacementAndMissingHeartbeat(t *testing.T) {
	start := time.Unix(300, 0)
	tracker := guardTracker{cleaned: true}
	tracker.step(start, 88, start, true, true)
	// A new manager PID with a fresh stamp must be accepted after a respawn.
	if tracker.step(start.Add(time.Second), 99, start.Add(time.Second), true, true) {
		t.Fatal("respawned manager PID triggered cleanup")
	}
	// Heartbeat disappearance while manager was alive is only acted on after
	// the grace window, not on the first missing sample.
	missing := start.Add(2 * time.Second)
	if tracker.step(missing, 0, time.Time{}, false, false) {
		t.Fatal("first missing heartbeat triggered cleanup")
	}
	var cleanedAt time.Time
	for offset := guardInterval; offset <= guardStaleGrace+200*time.Millisecond; offset += guardInterval {
		if tracker.step(missing.Add(offset), 0, time.Time{}, false, false) {
			cleanedAt = missing.Add(offset)
			break
		}
	}
	if cleanedAt.IsZero() || cleanedAt.Sub(missing) < guardStaleGrace || cleanedAt.Sub(missing) > guardStaleGrace+100*time.Millisecond {
		t.Fatalf("unexpected missing-heartbeat cleanup time: %s", cleanedAt.Sub(missing))
	}
}
