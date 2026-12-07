package progress

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/vishnu303/argus/pkg/logger"
	"github.com/vishnu303/argus/utils"
)

// ── ANSI codes ───────────────────────────────────────────────────────────────

const (
	Reset   = logger.Reset
	Bold    = logger.Bold
	Dim     = logger.Dim
	Red     = logger.Red
	Green   = logger.Green
	Yellow  = logger.Yellow
	Blue    = logger.Blue
	Cyan    = logger.Cyan
	White   = logger.White
	ClearLn = "\033[2K"
)

var spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

// ── Display helpers ──────────────────────────────────────────────────────────
// All line-based output goes through logger.Print so it is mirrored to the
// scan log file and ANSI-stripped when stdout is not a terminal. Only the
// transient spinner/carriage-return frames write directly to the terminal.

// Header prints a styled header box.
func Header(title string) {
	w := utf8.RuneCountInString(title) + 4
	top := "╭" + strings.Repeat("─", w) + "╮"
	mid := "│  " + title + "  │"
	bot := "╰" + strings.Repeat("─", w) + "╯"
	logger.Print("\n%s%s%s\n%s%s%s\n%s%s%s\n",
		Cyan+Bold, top, Reset,
		Cyan+Bold, mid, Reset,
		Cyan+Bold, bot, Reset)
}

// Section prints a section header with optional detail text.
func Section(name string, detail string) {
	if detail != "" {
		logger.Print("\n  %s▸ %s%s  %s%s%s\n", White+Bold, name, Reset, Dim, detail, Reset)
	} else {
		logger.Print("\n  %s▸ %s%s\n", White+Bold, name, Reset)
	}
}

// ItemOK prints a green ✓ status line.
func ItemOK(name string) {
	logger.Print("    %s✓%s %s\n", Green, Reset, name)
}

// ItemFail prints a red ✗ status line.
func ItemFail(name string, detail string) {
	if detail != "" {
		detail = utils.Truncate(detail, 40)
		logger.Print("    %s✗%s %s  %s%s%s\n", Red, Reset, name, Red+Dim, detail, Reset)
	} else {
		logger.Print("    %s✗%s %s\n", Red, Reset, name)
	}
}

// ItemPending prints a → pending item.
func ItemPending(name string) {
	logger.Print("    %s→%s %s\n", Yellow, Reset, name)
}

// ItemInfo prints a dim info line.
func ItemInfo(msg string) {
	logger.Print("    %s%s%s\n", Dim, msg, Reset)
}

// Summary prints the final aggregated summary bar.
func Summary(installed, skipped, failed int32, duration time.Duration) {
	logger.Print("\n")
	line := strings.Repeat("━", 50)
	logger.Print("  %s%s%s\n", Dim, line, Reset)

	var parts []string
	if installed > 0 {
		parts = append(parts, fmt.Sprintf("%s✓ %d installed%s", Green, installed, Reset))
	}
	if skipped > 0 {
		parts = append(parts, fmt.Sprintf("%s⊘ %d skipped%s", Yellow, skipped, Reset))
	}
	if failed > 0 {
		parts = append(parts, fmt.Sprintf("%s✗ %d failed%s", Red, failed, Reset))
	}
	parts = append(parts, fmt.Sprintf("%s⏱  %s%s", Dim, fmtDuration(duration), Reset))

	logger.Print("  %s\n", strings.Join(parts, "  "))
	logger.Print("  %s%s%s\n", Dim, line, Reset)
}

// UpdateSummary prints the final aggregated summary bar for `setup --update`.
func UpdateSummary(updated, upToDate, failed int32, duration time.Duration) {
	logger.Print("\n")
	line := strings.Repeat("━", 50)
	logger.Print("  %s%s%s\n", Dim, line, Reset)

	var parts []string
	if updated > 0 {
		parts = append(parts, fmt.Sprintf("%s✓ %d updated%s", Green, updated, Reset))
	}
	if upToDate > 0 {
		parts = append(parts, fmt.Sprintf("%s= %d up-to-date%s", Cyan, upToDate, Reset))
	}
	if failed > 0 {
		parts = append(parts, fmt.Sprintf("%s✗ %d failed%s", Red, failed, Reset))
	}
	parts = append(parts, fmt.Sprintf("%s⏱  %s%s", Dim, fmtDuration(duration), Reset))

	logger.Print("  %s\n", strings.Join(parts, "  "))
	logger.Print("  %s%s%s\n", Dim, line, Reset)
}

// Tip prints a dim tip line.
func Tip(msg string) {
	logger.Print("\n  %s▸ %s%s\n\n", Dim, msg, Reset)
}

// ── Tracker ──────────────────────────────────────────────────────────────────
// Thread-safe progress tracker with a live spinner.
// Contract: Safe for sequential Start/Complete/Fail; the only concurrency
// is the internal render goroutine. StopSpinner is idempotent.

type Tracker struct {
	mu sync.Mutex

	total     int
	completed int
	failed    int
	skipped   int

	active   map[string]time.Time
	start    time.Time
	frameIdx int

	stopCh    chan struct{}
	stoppedCh chan struct{}
	stopOnce  sync.Once
	spinning  bool
	stopped   bool
}

// writefLocked writes a transient terminal frame (spinner redraws, line
// erases). Terminal-only on purpose: carriage-return animation must not be
// mirrored into log files. Caller must hold t.mu.
func (t *Tracker) writefLocked(format string, args ...any) {
	fmt.Printf(format, args...)
}

func (t *Tracker) writef(format string, args ...any) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.writefLocked(format, args...)
}

// linefLocked prints a completed status line through the logger so it is
// mirrored to the scan log file. Caller must hold t.mu.
func (t *Tracker) linefLocked(format string, args ...any) {
	logger.Print(format, args...)
}

// NewTracker creates a new tracker for `total` items to install.
func NewTracker(total int) *Tracker {
	return &Tracker{
		total:     total,
		active:    make(map[string]time.Time),
		start:     time.Now(),
		stopCh:    make(chan struct{}),
		stoppedCh: make(chan struct{}),
	}
}

// RunSpinner starts the animated spinner in a background goroutine.
// Calling RunSpinner more than once or after StopSpinner is a safe no-op.
func (t *Tracker) RunSpinner() {
	t.mu.Lock()
	if t.spinning || t.stopped {
		t.mu.Unlock()
		return
	}
	t.spinning = true
	t.mu.Unlock()

	go func() {
		defer close(t.stoppedCh)
		ticker := time.NewTicker(80 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-t.stopCh:
				t.writef("\r%s", ClearLn) // erase spinner line
				return
			case <-ticker.C:
				if logger.IsStdoutTTY() {
					t.render()
				}
			}
		}
	}()
}

// StopSpinner stops the spinner goroutine and waits for it to finish.
// It is safe to call multiple times, and safe to call without RunSpinner.
func (t *Tracker) StopSpinner() {
	t.mu.Lock()
	t.stopped = true
	spinning := t.spinning
	t.mu.Unlock()

	t.stopOnce.Do(func() { close(t.stopCh) })

	if spinning {
		<-t.stoppedCh
	}
}

func (t *Tracker) render() {
	t.mu.Lock()
	defer t.mu.Unlock()

	frame := spinnerFrames[t.frameIdx%len(spinnerFrames)]
	t.frameIdx++

	done := t.completed + t.skipped + t.failed
	elapsed := time.Since(t.start)

	// ── progress bar ──
	barW := 20
	pct := 0.0
	if t.total > 0 {
		pct = float64(done) / float64(t.total) * 100
	}
	bar := logger.Bar(pct, barW)

	// ── active tool names (sorted for a stable, non-flickering display) ──
	names := make([]string, 0, len(t.active))
	for n := range t.active {
		names = append(names, n)
	}
	slices.Sort(names)
	activeStr := ""
	if len(names) > 0 {
		if len(names) <= 3 {
			activeStr = strings.Join(names, ", ")
		} else {
			activeStr = fmt.Sprintf("%s +%d more", strings.Join(names[:3], ", "), len(names)-3)
		}
	}

	t.writefLocked("\r%s    %s%s%s %s [%s%d%s/%d] %s %s%s%s",
		ClearLn,
		Cyan, frame, Reset,
		bar,
		Bold, done, Reset, t.total,
		activeStr,
		Dim, fmtDuration(elapsed), Reset,
	)
}

// Start marks a tool as being actively installed.
func (t *Tracker) Start(name string) {
	t.mu.Lock()
	t.active[name] = time.Now()
	t.mu.Unlock()
}

// Complete marks a tool as successfully installed. Prints a ✓ line.
func (t *Tracker) Complete(name string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	startTime, ok := t.active[name]
	delete(t.active, name)
	dur := time.Duration(0)
	if ok {
		dur = time.Since(startTime)
	}
	t.completed++

	if logger.IsStdoutTTY() {
		t.writefLocked("\r%s", ClearLn)
	}
	t.linefLocked("    %s✓%s %-30s %s%s%s\n", Green, Reset, name, Dim, fmtShort(dur), Reset)
}

// Fail marks a tool as failed. Prints a ✗ line.
func (t *Tracker) Fail(name string, errMsg string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	delete(t.active, name)
	t.failed++

	short := utils.Truncate(errMsg, 35)

	if logger.IsStdoutTTY() {
		t.writefLocked("\r%s", ClearLn)
	}
	t.linefLocked("    %s✗%s %-30s %s%s%s\n", Red, Reset, name, Red+Dim, short, Reset)
}

// Skip records a skipped item (already installed).
func (t *Tracker) Skip(name string) {
	t.mu.Lock()
	delete(t.active, name)
	t.skipped++
	t.mu.Unlock()
}

// Stats returns the final counts.
func (t *Tracker) Stats() (installed, skipped, failed int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.completed, t.skipped, t.failed
}

// ── Helpers ──────────────────────────────────────────────────────────────────

func fmtDuration(d time.Duration) string {
	return logger.FmtDuration(d)
}

func fmtShort(d time.Duration) string {
	if d < time.Second {
		return fmt.Sprintf("%dms", d.Milliseconds())
	}
	if d < time.Minute {
		return fmt.Sprintf("%.1fs", d.Seconds())
	}
	return fmtDuration(d)
}
