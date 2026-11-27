package duration

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Spec represents a VoidPass rotation interval (e.g. 14d, 6w, 2mo, 1y).
type Spec struct {
	Value int
	Unit  string // "d", "w", "mo", "y"
}

// Parse parses human rotation intervals: Nd, Nw, Nmo, Ny (with N >= 1).
func Parse(s string) (Spec, error) {
	raw := strings.ToLower(strings.TrimSpace(s))
	if raw == "" {
		return Spec{}, fmt.Errorf("duration cannot be empty")
	}

	var unit, numStr string
	switch {
	case strings.HasSuffix(raw, "mo"):
		unit = "mo"
		numStr = strings.TrimSuffix(raw, "mo")
	case strings.HasSuffix(raw, "d"):
		unit = "d"
		numStr = strings.TrimSuffix(raw, "d")
	case strings.HasSuffix(raw, "w"):
		unit = "w"
		numStr = strings.TrimSuffix(raw, "w")
	case strings.HasSuffix(raw, "y"):
		unit = "y"
		numStr = strings.TrimSuffix(raw, "y")
	default:
		return Spec{}, fmt.Errorf("invalid duration %q (use suffixes d, w, mo, or y, e.g. 90d, 6w, 3mo, 1y)", s)
	}

	n, err := strconv.Atoi(numStr)
	if err != nil || n < 1 {
		return Spec{}, fmt.Errorf("invalid duration %q: amount must be a positive integer", s)
	}
	return Spec{Value: n, Unit: unit}, nil
}

// String returns the canonical compact string (e.g. "90d", "3mo").
func (d Spec) String() string {
	return strconv.Itoa(d.Value) + d.Unit
}

// LongString returns a spelled-out human string (e.g. "90 days", "1 month").
func (d Spec) LongString() string {
	var name string
	switch d.Unit {
	case "d":
		name = "day"
	case "w":
		name = "week"
	case "mo":
		name = "month"
	case "y":
		name = "year"
	default:
		return d.String()
	}
	if d.Value != 1 {
		name += "s"
	}
	return fmt.Sprintf("%d %s", d.Value, name)
}

// Add returns t advanced by this duration using calendar-aware date arithmetic.
func (d Spec) Add(t time.Time) time.Time {
	switch d.Unit {
	case "d":
		return t.AddDate(0, 0, d.Value)
	case "w":
		return t.AddDate(0, 0, d.Value*7)
	case "mo":
		return t.AddDate(0, d.Value, 0)
	case "y":
		return t.AddDate(d.Value, 0, 0)
	default:
		return t
	}
}

// FormatAge formats an elapsed duration in friendly day/hour/minute wording.
func FormatAge(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	days := int(d / (24 * time.Hour))
	if days >= 1 {
		if days == 1 {
			return "1 day"
		}
		return fmt.Sprintf("%d days", days)
	}
	hours := int(d / time.Hour)
	if hours >= 1 {
		if hours == 1 {
			return "1 hour"
		}
		return fmt.Sprintf("%d hours", hours)
	}
	mins := max(1, int(d/time.Minute))
	if mins == 1 {
		return "1 minute"
	}
	return fmt.Sprintf("%d minutes", mins)
}
