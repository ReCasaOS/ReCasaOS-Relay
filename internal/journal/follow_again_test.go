package journal

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// follower starts Follow on dirs with a clock at at(100), waits for its first
// look by probing probeFile, and returns its channel.
func follower(t *testing.T, probeFile string, dirs ...string) chan Entry {
	t.Helper()
	old := followEvery
	followEvery = 10 * time.Millisecond
	t.Cleanup(func() { followEvery = old })
	ctx, cancel := context.WithCancel(context.Background())
	out := make(chan Entry, 1000)
	done := make(chan struct{})
	go func() {
		(&Reader{Dirs: dirs, Now: func() time.Time { return at(100) }}).Follow(ctx, Query{}, out)
		close(done)
	}()
	t.Cleanup(func() { cancel(); <-done })
	for i := 0; ; i++ {
		appendLines(t, probeFile, jsonLine(Entry{Time: stampOf(at(101)), Src: "front", Msg: fmt.Sprint("probe", i)}))
		select {
		case e := <-out:
			if !strings.HasPrefix(e.Msg, "probe") {
				t.Fatalf("sent a line written before Follow: %+v", e)
			}
		case <-time.After(50 * time.Millisecond):
			continue
		}
		break
	}
	for quiet := false; !quiet; { // late probes
		select {
		case e := <-out:
			if !strings.HasPrefix(e.Msg, "probe") {
				t.Fatalf("sent a line written before Follow: %+v", e)
			}
		case <-time.After(100 * time.Millisecond):
			quiet = true
		}
	}
	return out
}

// wantOnly reads out until it is quiet and fails unless it got exactly want, in order.
func wantOnly(t *testing.T, out chan Entry, want ...string) {
	t.Helper()
	var got []string
	for quiet := false; !quiet; {
		select {
		case e := <-out:
			got = append(got, e.Msg)
		case <-time.After(300 * time.Millisecond):
			quiet = true
		}
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %d lines %.300q, want %q", len(got), got, want)
	}
}

// oldLines writes five lines older than the follower to name.
func oldLines(t *testing.T, name string) {
	t.Helper()
	for i := range 5 {
		appendLines(t, name, jsonLine(Entry{Time: stampOf(at(i)), Src: "relay", Msg: fmt.Sprint("old", i)}))
	}
}

// A file the follower does not find for a moment (its folder could not be
// read, a mount went away) keeps its place: nothing is sent again, and the
// lines written meanwhile are sent, whatever their times.
func TestFollowKeepsThePlaceOfAFileLostForAMoment(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not rename a file that is open")
	}
	dir := t.TempDir()
	day := filepath.Join(dir, "enrolment-2026-11-13.jsonl")
	other := filepath.Join(dir, "front-2026-11-13.jsonl")
	oldLines(t, day)
	out := follower(t, other, dir)
	appendLines(t, day, jsonLine(Entry{Time: stampOf(at(110)), Src: "relay", Msg: "seen"}))
	wantOnly(t, out, "seen")

	hidden := day + ".hidden" // not a name the reader lists
	if err := os.Rename(day, hidden); err != nil {
		t.Fatal(err)
	}
	// A line of another file comes through: the follower has looked since, and did not find the file.
	appendLines(t, other, jsonLine(Entry{Time: stampOf(at(111)), Src: "front", Msg: "meanwhile"}))
	wantOnly(t, out, "meanwhile")
	// Written while it was lost: one in the millisecond of the last line read, one stamped before it.
	appendLines(t, hidden,
		jsonLine(Entry{Time: stampOf(at(110)), Src: "relay", Msg: "same millisecond"}),
		jsonLine(Entry{Time: stampOf(at(109)), Src: "relay", Msg: "stamped before"}),
		jsonLine(Entry{Time: stampOf(at(120)), Src: "relay", Msg: "during"}))
	if err := os.Rename(hidden, day); err != nil {
		t.Fatal(err)
	}
	appendLines(t, day, jsonLine(Entry{Time: stampOf(at(130)), Src: "relay", Msg: "after"}))
	wantOnly(t, out, "stamped before", "same millisecond", "during", "after")
}

// Past followKeep looks the file is let go. If it comes back it is a file
// found late: its lines older than the follower stay out.
func TestFollowLeavesOutTheOldLinesAfterALongLoss(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not rename a file that is open")
	}
	old := followKeep
	followKeep = 2
	t.Cleanup(func() { followKeep = old })
	dir := t.TempDir()
	day := filepath.Join(dir, "enrolment-2026-11-13.jsonl")
	other := filepath.Join(dir, "front-2026-11-13.jsonl")
	oldLines(t, day)
	out := follower(t, other, dir)

	hidden := day + ".hidden"
	if err := os.Rename(day, hidden); err != nil {
		t.Fatal(err)
	}
	for i := range 4 { // each line that comes through is one more look without the file
		w := fmt.Sprint("meanwhile", i)
		appendLines(t, other, jsonLine(Entry{Time: stampOf(at(111 + i)), Src: "front", Msg: w}))
		wantOnly(t, out, w)
	}
	// A file that had kept its place would send this line, whatever its time.
	appendLines(t, hidden, jsonLine(Entry{Time: stampOf(at(50)), Src: "relay", Msg: "stamped before the follower"}))
	if err := os.Rename(hidden, day); err != nil {
		t.Fatal(err)
	}
	appendLines(t, day, jsonLine(Entry{Time: stampOf(at(140)), Src: "relay", Msg: "back"}))
	wantOnly(t, out, "back")
}

// A file that was there before the follower but that it could not read at
// its first look is not a new file: only its lines written since are sent.
func TestFollowLeavesOutTheOldLinesOfAFileFoundLate(t *testing.T) {
	dir := t.TempDir()
	other := filepath.Join(dir, "front-2026-11-13.jsonl")
	late := filepath.Join(dir, "share-2026-11-13.jsonl")
	hidden := late + ".hidden"
	oldLines(t, hidden)
	out := follower(t, other, dir)
	appendLines(t, hidden, jsonLine(Entry{Time: stampOf(at(150)), Src: "share", Msg: "fresh"}))
	if err := os.Rename(hidden, late); err != nil {
		t.Fatal(err)
	}
	wantOnly(t, out, "fresh")
}

// A file created after the follower started is read from its first line.
func TestFollowReadsANewFileFromItsStart(t *testing.T) {
	dir := t.TempDir()
	other := filepath.Join(dir, "front-2026-11-13.jsonl")
	out := follower(t, other, dir)
	day := filepath.Join(dir, "share-2026-11-14.jsonl")
	appendLines(t, day,
		jsonLine(Entry{Time: stampOf(at(100)), Src: "share", Msg: "first"}), // the follower's own millisecond
		jsonLine(Entry{Time: stampOf(at(160)), Src: "share", Msg: "second"}))
	wantOnly(t, out, "first", "second")
}
