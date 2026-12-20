// Package permanent keeps the agent installed between audits: settings,
// schedule, outbox, installation and removal. The agent stays read-only:
// it only writes in its own directories and its systemd units.
package permanent

import (
	"errors"
	"time"
)

// Schedule is the rhythm chosen on the platform for this server. Hours are
// in the local time of the server.
type Schedule struct {
	// Full is how often the full audit runs: daily, 2d, 3d, weekly, monthly.
	Full string `json:"full"`
	// Day is the weekday for weekly and monthly audits (1 Monday ... 7 Sunday);
	// monthly means the first such day of the month.
	Day int `json:"day"`
	// From and To bound the window (hours, To may be after midnight).
	From int `json:"from"`
	To   int `json:"to"`
	// Deep is how often the full audit includes the deep scan: weekly, monthly, manual.
	Deep string `json:"deep"`
	// Beat is the minutes between two heartbeats: 5, 15, 30 or 60.
	Beat int `json:"beat"`
}

// DefaultSchedule is used until the platform sends one.
var DefaultSchedule = Schedule{Full: "daily", Day: 7, From: 2, To: 5, Deep: "weekly", Beat: 15}

// Validate refuses anything outside the fixed choices of the platform.
func (s Schedule) Validate() error {
	switch s.Full {
	case "daily", "2d", "3d", "weekly", "monthly":
	default:
		return errors.New("unknown audit rhythm")
	}
	switch s.Deep {
	case "weekly", "monthly", "manual":
	default:
		return errors.New("unknown deep scan rhythm")
	}
	switch s.Beat {
	case 5, 15, 30, 60:
	default:
		return errors.New("unknown heartbeat interval")
	}
	if s.Day < 1 || s.Day > 7 || s.From < 0 || s.From > 23 || s.To < 0 || s.To > 23 || s.From == s.To {
		return errors.New("bad day or window")
	}
	return nil
}

// slot is the planned start of the audit for the window opening on the
// day of d. frac (0 to 1, drawn at installation) spreads servers in the window.
func (s Schedule) slot(d time.Time, frac float64) time.Time {
	minutes := ((s.To - s.From + 24) % 24) * 60
	start := time.Date(d.Year(), d.Month(), d.Day(), s.From, 0, 0, 0, d.Location())
	return start.Add(time.Duration(frac * float64(minutes) * float64(time.Minute)))
}

// eligible says whether the slot opening on the day of d may run an audit.
func (s Schedule) eligible(d, slot, last time.Time) bool {
	weekday := int(d.Weekday())
	if weekday == 0 {
		weekday = 7
	}
	switch s.Full {
	case "2d", "3d":
		n := map[string]int{"2d": 2, "3d": 3}[s.Full]
		// The previous audit ran a few minutes after its slot, so the slot n-1
		// days later is just under (n-1) days away; two hours of margin keep a
		// change of summer time from moving the audit by a day.
		return last.IsZero() || slot.Sub(last) >= time.Duration(n-1)*24*time.Hour+2*time.Hour
	case "weekly":
		return weekday == s.Day
	case "monthly":
		return weekday == s.Day && d.Day() <= 7
	}
	return true
}

// FullDue says whether a full audit should run now, given the last one.
// A slot missed (server off) is caught up at the next check.
func (s Schedule) FullDue(now, last time.Time, frac float64) bool {
	for k := 0; k <= 40; k++ {
		d := now.AddDate(0, 0, -k)
		slot := s.slot(d, frac)
		if slot.After(now) || !s.eligible(d, slot, last) {
			continue
		}
		return last.Before(slot)
	}
	return false
}

// NextFull is the next planned full audit (now when one is due).
func (s Schedule) NextFull(now, last time.Time, frac float64) time.Time {
	if s.FullDue(now, last, frac) {
		return now
	}
	for k := 0; k <= 40; k++ {
		d := now.AddDate(0, 0, k)
		slot := s.slot(d, frac)
		if slot.After(now) && s.eligible(d, slot, last) {
			return slot
		}
	}
	return time.Time{}
}

// DeepDue says whether the next full audit includes the deep scan.
func (s Schedule) DeepDue(now, lastDeep time.Time) bool {
	switch s.Deep {
	case "weekly":
		// Margins of half a day: the slot moves by a few minutes from one audit to the next.
		return lastDeep.IsZero() || now.Sub(lastDeep) >= 6*24*time.Hour-12*time.Hour
	case "monthly":
		return lastDeep.IsZero() || now.Sub(lastDeep) >= 26*24*time.Hour
	}
	return false
}

// NextDeep is the first planned full audit that includes the deep scan
// (zero when the deep scan runs only on request).
func (s Schedule) NextDeep(now, last, lastDeep time.Time, frac float64) time.Time {
	if s.Deep == "manual" {
		return time.Time{}
	}
	at, prev := now, last
	for i := 0; i < 40; i++ {
		next := s.NextFull(at, prev, frac)
		if next.IsZero() {
			return next
		}
		if s.DeepDue(next, lastDeep) {
			return next
		}
		// Simulate that audit, then look for the following one.
		at, prev = next.Add(time.Minute), next.Add(time.Minute)
	}
	return time.Time{}
}
