package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	guardInterval   = 25 * time.Millisecond
	heartbeatMaxAge = 2 * time.Second
	guardStaleGrace = 1500 * time.Millisecond
	guardPauseReset = 500 * time.Millisecond
)

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	if data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat")); err == nil {
		text := string(data)
		if end := strings.LastIndex(text, ")"); end >= 0 && end+2 < len(text) {
			state := text[end+2]
			if state == 'Z' || state == 'X' {
				return false
			}
		}
	}
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}

func readHeartbeat() (int, time.Time, bool) {
	data, err := os.ReadFile(heartbeatPath)
	if err != nil {
		return 0, time.Time{}, false
	}
	fields := strings.Fields(string(data))
	if len(fields) < 2 {
		return 0, time.Time{}, false
	}
	pid, pidErr := strconv.Atoi(fields[0])
	stamp, stampErr := strconv.ParseInt(fields[1], 10, 64)
	if pidErr != nil || stampErr != nil || pid <= 0 || stamp <= 0 {
		return 0, time.Time{}, false
	}
	return pid, time.Unix(0, stamp), true
}

// guardTracker decides when the watchdog should remove the plugin-owned nft
// table. A dead process triggers immediate fail-open cleanup. A live process
// with a stale heartbeat must remain stale for guardStaleGrace, and a long gap
// between watchdog ticks (host or container scheduling pause) restarts that
// grace period so transient CPU starvation cannot tear down active capture.
type guardTracker struct {
	cleaned      bool
	sawHeartbeat bool
	trackedPID   int
	staleSince   time.Time
	lastTick     time.Time
}

func (tracker *guardTracker) step(now time.Time, pid int, stamp time.Time, present, alive bool) bool {
	pauseReset := !tracker.lastTick.IsZero() && now.Sub(tracker.lastTick) > guardPauseReset
	tracker.lastTick = now
	if pauseReset {
		tracker.staleSince = time.Time{}
	}
	if present && alive {
		if pid != tracker.trackedPID {
			tracker.trackedPID = pid
			tracker.staleSince = time.Time{}
		}
		if now.Sub(stamp) <= heartbeatMaxAge {
			tracker.sawHeartbeat = true
			tracker.cleaned = false
			tracker.staleSince = time.Time{}
			return false
		}
		if pauseReset || tracker.staleSince.IsZero() {
			tracker.staleSince = now
		}
		if now.Sub(tracker.staleSince) >= guardStaleGrace {
			tracker.cleaned = true
			tracker.sawHeartbeat = false
			tracker.trackedPID = 0
			tracker.staleSince = time.Time{}
			return true
		}
		return false
	}
	if present && !alive {
		tracker.staleSince = time.Time{}
		tracker.trackedPID = 0
		if tracker.cleaned {
			tracker.sawHeartbeat = false
			return false
		}
		tracker.cleaned = true
		tracker.sawHeartbeat = false
		return true
	}
	if tracker.sawHeartbeat {
		if tracker.staleSince.IsZero() {
			tracker.staleSince = now
		}
		if now.Sub(tracker.staleSince) >= guardStaleGrace {
			tracker.cleaned = true
			tracker.sawHeartbeat = false
			tracker.trackedPID = 0
			tracker.staleSince = time.Time{}
			return true
		}
	}
	return false
}

// runGuard is a tiny procd-supervised watchdog. If the capture process exits
// or stops refreshing its heartbeat, it deletes only the plugin-owned nft
// table so new connections immediately take the normal routing path.
func runGuard() error {
	if err := os.MkdirAll(adminDir, 0700); err != nil {
		return err
	}
	if err := os.Chmod(adminDir, 0700); err != nil {
		return err
	}
	firewall := newNftablesManager("", "", log.New(os.Stderr, "guard ", log.LstdFlags|log.LUTC))
	cleanup := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := firewall.Cleanup(ctx); err != nil {
			log.Printf("watchdog firewall cleanup failed: %v", err)
		}
	}
	cleanup()
	tracker := guardTracker{cleaned: true}
	writeReady := func() {
		marker := "0"
		if tracker.cleaned {
			marker = "1"
		}
		_ = writeAtomicFile(guardReadyPath, fmt.Sprintf("%d %s %d\n", os.Getpid(), marker, time.Now().UnixNano()), 0600)
	}
	writeReady()
	lastReadyState := tracker.cleaned
	ticks := 0

	signals := make(chan os.Signal, 2)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(signals)
	ticker := time.NewTicker(guardInterval)
	defer ticker.Stop()
	for {
		select {
		case <-signals:
			cleanup()
			_ = os.Remove(guardReadyPath)
			return nil
		case <-ticker.C:
			pid, stamp, ok := readHeartbeat()
			alive := ok && processAlive(pid)
			if tracker.step(time.Now(), pid, stamp, ok, alive) {
				log.Printf("watchdog firewall cleanup pid=%d alive=%v heartbeat=%v", pid, alive, ok)
				cleanup()
			}
			ticks++
			if tracker.cleaned != lastReadyState || ticks >= 20 {
				writeReady()
				lastReadyState = tracker.cleaned
				ticks = 0
			}
		}
	}
}
