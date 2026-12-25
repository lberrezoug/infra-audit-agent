package permanent

import (
	"testing"
	"time"
)

var loc = time.FixedZone("server", 3600)

func at(day, hour, min int) time.Time {
	// December 2026: the 1st is a Tuesday, the 6th a Sunday.
	return time.Date(2026, 12, day, hour, min, 0, 0, loc)
}

func TestValidate(t *testing.T) {
	if err := DefaultSchedule.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := []Schedule{
		{Full: "hourly", Day: 1, From: 2, To: 5, Deep: "weekly", Beat: 15},
		{Full: "daily", Day: 0, From: 2, To: 5, Deep: "weekly", Beat: 15},
		{Full: "daily", Day: 1, From: 2, To: 2, Deep: "weekly", Beat: 15},
		{Full: "daily", Day: 1, From: 2, To: 24, Deep: "weekly", Beat: 15},
		{Full: "daily", Day: 1, From: 2, To: 5, Deep: "daily", Beat: 15},
		{Full: "daily", Day: 1, From: 2, To: 5, Deep: "weekly", Beat: 1},
	}
	for _, s := range bad {
		if s.Validate() == nil {
			t.Errorf("%+v accepted", s)
		}
	}
}

func TestDailyAfterInstall(t *testing.T) {
	s := DefaultSchedule // 2 h to 5 h, frac 0.5: slot 3 h 30
	installed := at(10, 15, 0)
	if s.FullDue(at(10, 16, 0), installed, 0.5) {
		t.Fatal("due the same afternoon")
	}
	if s.FullDue(at(11, 3, 29), installed, 0.5) {
		t.Fatal("due before the slot")
	}
	if !s.FullDue(at(11, 3, 31), installed, 0.5) {
		t.Fatal("not due after the slot")
	}
	if got := s.NextFull(at(10, 16, 0), installed, 0.5); !got.Equal(at(11, 3, 30)) {
		t.Fatalf("next %v", got)
	}
	// Server off during the night: caught up in the morning.
	if !s.FullDue(at(11, 9, 0), installed, 0.5) {
		t.Fatal("missed slot not caught up")
	}
	// Done at 3 h 35: nothing more until the next night.
	if s.FullDue(at(11, 12, 0), at(11, 3, 35), 0.5) {
		t.Fatal("due twice in a night")
	}
}

func TestWindowAfterMidnight(t *testing.T) {
	s := DefaultSchedule
	s.From, s.To = 23, 1 // slot 0 h with frac 0.5
	if got := s.NextFull(at(10, 12, 0), at(10, 11, 0), 0.5); !got.Equal(at(11, 0, 0)) {
		t.Fatalf("next %v", got)
	}
}

func TestEveryTwoDays(t *testing.T) {
	s := DefaultSchedule
	s.Full = "2d"
	last := at(10, 15, 0)
	if s.FullDue(at(11, 4, 0), last, 0.5) {
		t.Fatal("due after 13 h")
	}
	if !s.FullDue(at(12, 4, 0), last, 0.5) {
		t.Fatal("not due after 2 days")
	}
	last = at(12, 3, 35)
	if s.FullDue(at(13, 4, 0), last, 0.5) || !s.FullDue(at(14, 4, 0), last, 0.5) {
		t.Fatal("not every other night")
	}
}

func TestWeeklyAndMonthly(t *testing.T) {
	s := DefaultSchedule
	s.Full, s.Day = "weekly", 7 // Sunday
	last := at(1, 12, 0)
	if got := s.NextFull(at(1, 12, 0), last, 0); !got.Equal(at(6, 2, 0)) {
		t.Fatalf("weekly next %v", got)
	}
	if s.FullDue(at(5, 4, 0), last, 0) || !s.FullDue(at(6, 4, 0), last, 0) {
		t.Fatal("weekly due on the wrong day")
	}
	s.Full, s.Day = "monthly", 2 // first Tuesday: the 1st of December, then 5 January
	if got := s.NextFull(at(1, 12, 0), at(1, 3, 0), 0); !got.Equal(time.Date(2027, 1, 5, 2, 0, 0, 0, loc)) {
		t.Fatalf("monthly next %v", got)
	}
}

func TestDeep(t *testing.T) {
	s := DefaultSchedule
	if !s.DeepDue(at(10, 3, 0), time.Time{}) || s.DeepDue(at(10, 3, 0), at(8, 3, 0)) || !s.DeepDue(at(14, 3, 0), at(8, 3, 0)) {
		t.Fatal("weekly deep")
	}
	if got := s.NextDeep(at(10, 12, 0), at(10, 3, 30), at(8, 3, 30), 0.5); !got.Equal(at(14, 3, 30)) {
		t.Fatalf("next deep %v", got)
	}
	s.Deep = "manual"
	if s.DeepDue(at(10, 3, 0), time.Time{}) || !s.NextDeep(at(10, 12, 0), at(10, 3, 0), time.Time{}, 0.5).IsZero() {
		t.Fatal("manual deep planned")
	}
}

func TestEveryTwoDaysAcrossSummerTime(t *testing.T) {
	paris, err := time.LoadLocation("Europe/Paris")
	if err != nil {
		t.Skip("no time zone data")
	}
	s := DefaultSchedule
	s.Full = "2d"
	// Clocks go back on 25 October 2026: the night of the 25th is 25 hours long.
	last := time.Date(2026, 10, 24, 3, 35, 0, 0, paris)
	if s.FullDue(time.Date(2026, 10, 25, 4, 0, 0, 0, paris), last, 0.5) {
		t.Fatal("due after one night")
	}
	if !s.FullDue(time.Date(2026, 10, 26, 4, 0, 0, 0, paris), last, 0.5) {
		t.Fatal("not due after two nights")
	}
}

func TestADateInTheFutureIsForgotten(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	past := now.Add(-time.Hour)
	s := State{LastFull: now.AddDate(1, 0, 0), LastDeep: past}
	s.ForgetFuture(now)
	for wait, kept := range map[time.Duration]bool{MaxUpdateWait: true, 30 * 24 * time.Hour: false} {
		u := State{UpdateNext: now.Add(wait)}
		if u.ForgetFuture(now); u.UpdateNext.IsZero() == kept {
			t.Errorf("update in %s: %s", wait, u.UpdateNext)
		}
	}
	step := State{LastFull: now.Add(time.Minute)}
	if step.ForgetFuture(now); step.LastFull.IsZero() {
		t.Error("a small step of the clock would run a second audit")
	}
	if !s.LastFull.IsZero() || !s.LastDeep.Equal(past) || !DefaultSchedule.FullDue(now, s.LastFull, 0) {
		t.Fatalf("%+v", s)
	}
}
