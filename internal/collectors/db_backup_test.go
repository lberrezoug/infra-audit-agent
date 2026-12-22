package collectors

import (
	"context"
	"strings"
	"testing"
	"time"

	"agent/internal/runner"
)

func TestDatabaseFromLab(t *testing.T) {
	f, err := Database{}.Collect(context.Background(), labDeps(t))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]any{
		"engine": "MariaDB", "engine_version": "10.11.14", "uptime_s": 18552, "max_used_connections": 7,
		"max_connections": 151, "slow_query_log": false, "slow_queries": 0, "users_without_password": 1,
		"buffer_pool_mb": 128, "flush_log_at_trx_commit": 1, "buffer_pool_hit_ratio": 0.9865, "tmp_disk_ratio": 0.7117,
	} {
		if f[k] != v {
			t.Errorf("%s = %v, want %v", k, f[k], v)
		}
	}
	if m := f["memory"].(map[string]any); m["buffer_pool_mb"] != 128 || m["other_global_mb"] != 273 || m["per_connection_kb"] != 3012 || m["rss_mb"] != 203 {
		t.Errorf("memory = %v", m)
	}
	if e := f["tables_by_engine"].(map[string]any); e["InnoDB"] != 218 {
		t.Errorf("engines = %v", e)
	}
	pb := f["perf_booster_db"].([]any)
	if len(pb) != 8 || pb[0].(map[string]any)["setting"] != "innodb_flush_log_at_trx_commit" || pb[0].(map[string]any)["recommended"] != "2" {
		t.Errorf("perf_booster_db = %v", pb)
	}
}

func TestBackupsFromLab(t *testing.T) {
	now := func() time.Time { return time.Date(2026, 12, 9, 12, 13, 0, 0, time.UTC) }
	f, err := Backups{Now: now}.Collect(context.Background(), labDeps(t))
	if err != nil {
		t.Fatal(err)
	}
	s := f["schedules"].([]any)
	if len(s) != 1 || s[0].(map[string]any)["period"] != "daily" || s[0].(map[string]any)["last_run"] != "2026-12-09 00:14" || s[0].(map[string]any)["retention"] != 4 || s[0].(map[string]any)["storage"] != "server" {
		t.Errorf("schedules = %v", s)
	}
	dumps := f["dumps"].([]any)
	if len(dumps) < 2 || dumps[0].(map[string]any)["status"] != "OK" || dumps[0].(map[string]any)["storage"] != "local" {
		t.Errorf("dumps = %v", dumps)
	}
	if f["latest_dump_age_h"] != 12 || f["offsite_copy"] != false {
		t.Errorf("age=%v offsite=%v", f["latest_dump_age_h"], f["offsite_copy"])
	}
}

func TestDatabaseOmitsUnparsableValues(t *testing.T) {
	d := labDeps(t)
	d.Run = runner.NewFake(map[string]runner.Result{
		"db-version":         {Stdout: []byte("10.11.14-MariaDB\n")},
		"db-empty-passwords": {Stdout: []byte("Warning: something\n")},
		"db-status":          {Stdout: []byte("garbage\n")},
	})
	f, _ := Database{}.Collect(context.Background(), d)
	for _, k := range []string{"users_without_password", "uptime_s", "max_used_connections", "max_connections", "flush_log_at_trx_commit"} {
		if _, ok := f[k]; ok {
			t.Errorf("%s must be absent, got %v", k, f[k])
		}
	}
}

func TestDBMemoryWithoutBufferPool(t *testing.T) {
	if m := dbMemory(map[string]string{"sort_buffer_size": "1"}); m != nil {
		t.Errorf("m = %v", m)
	}
	m := dbMemory(map[string]string{"innodb_buffer_pool_size": "1073741824"})
	if m["buffer_pool_mb"] != 1024 || m["other_global_mb"] != nil || m["per_connection_kb"] != nil {
		t.Errorf("m = %v", m)
	}
}

func dumpXML(dumps ...string) runner.Result {
	return runner.Result{Stdout: []byte("<response><errcode>0</errcode><data><dump-list>" + strings.Join(dumps, "") + "</dump-list></data></response>")}
}

func dumpItem(created, status string) string {
	return `<dump creation-date="` + created + `" isFull="true" size="1048576"><dump-status dump-status="` + status + `" backup-process-status="` + status + `"/><storages><storage>local</storage></storages></dump>`
}

func TestAFailedBackupIsNotTheLatestBackup(t *testing.T) {
	d := labDeps(t)
	now := func() time.Time { return time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC) }
	d.Run = failRunner(d.Run, nil, map[string]runner.Result{"pmm-dumps": dumpXML(dumpItem("2612010000", "OK"), dumpItem("2612102300", "ERROR"))})
	f, _ := Backups{Now: now}.Collect(context.Background(), d)
	if f["latest_dump_age_h"] != 240 {
		t.Errorf("age = %v, want 240 (the last good one, 10 days ago)", f["latest_dump_age_h"])
	}
	d.Run = failRunner(d.Run, nil, map[string]runner.Result{"pmm-dumps": dumpXML(dumpItem("2612102300", "ERROR"))})
	f, _ = Backups{Now: now}.Collect(context.Background(), d)
	if v, ok := f["latest_dump_age_h"]; ok {
		t.Errorf("age = %v without any good backup", v)
	}
}

func TestBackupTimesAreInTheServerTimeZone(t *testing.T) {
	algiers := time.FixedZone("CET", 3600)
	d := labDeps(t)
	d.Run = failRunner(d.Run, nil, map[string]runner.Result{"pmm-dumps": dumpXML(dumpItem("2612110000", "OK"))})
	f, _ := Backups{Now: func() time.Time { return time.Date(2026, 12, 11, 2, 30, 0, 0, algiers) }}.Collect(context.Background(), d)
	if f["latest_dump_age_h"] != 2 {
		t.Errorf("age = %v, want 2", f["latest_dump_age_h"])
	}
}

func TestRemoteBackups(t *testing.T) {
	now := func() time.Time { return time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC) }
	const local = "backup_local_setting_last_backup_time\t2026-12-11T08:15:23+0000\n"
	for _, tt := range []struct {
		name, out string
		want      map[string]any
	}{
		{"local only", local, map[string]any{"found": false}},
		{"none at all", "", map[string]any{"found": false}},
		// Names recorded on the lab with an FTP storage.
		{"ftp", local + "backup_ftp_settinglast_backup_time\t2026-12-11T04:00:00+0000\n", map[string]any{"found": true, "age_h": 5}},
		{"the most recent storage counts", "backup_ftp_settinglast_backup_time\t2026-12-01T08:00:00+0000\nbackup_google-drive-backup_settinglast_backup_time\t2026-12-11T06:30:00+0000\n",
			map[string]any{"found": true, "age_h": 2}},
		{"unreadable date", "backup_ftp_settinglast_backup_time\tyesterday\n", nil},
	} {
		d := labDeps(t)
		d.Run = failRunner(d.Run, nil, map[string]runner.Result{"backup-last": {Stdout: []byte(tt.out)}, "backup-other-levels": {Stdout: []byte("2\n")}, "backup-other-last": {Stdout: []byte("2026-12-10\n")}})
		f, _ := Backups{Now: now}.Collect(context.Background(), d)
		got, _ := f["remote_backup"].(map[string]any)
		if len(got) != len(tt.want) || got["found"] != tt.want["found"] || got["age_h"] != tt.want["age_h"] {
			t.Errorf("%s: remote_backup = %v, want %v", tt.name, f["remote_backup"], tt.want)
		}
		if f["other_level_last_run"] != "2026-12-10" {
			t.Errorf("%s: other_level_last_run = %v", tt.name, f["other_level_last_run"])
		}
		if f["other_level_schedules"] != 2 {
			t.Errorf("%s: other_level_schedules = %v", tt.name, f["other_level_schedules"])
		}
	}
	d := labDeps(t)
	d.Run = failRunner(d.Run, map[string]error{"backup-last": runner.ErrTimeout, "backup-other-levels": runner.ErrTimeout}, nil)
	f, err := Backups{Now: now}.Collect(context.Background(), d)
	if _, ok := f["remote_backup"]; ok || err == nil {
		t.Errorf("not read: remote_backup must be absent and noted (%v, %v)", f["remote_backup"], err)
	}
	if _, ok := f["other_level_schedules"]; ok {
		t.Error("other_level_schedules must be absent")
	}
}

func TestAFailedRemoteCopyIsNotACopy(t *testing.T) {
	d := labDeps(t)
	bad := strings.Replace(dumpItem("2612102300", "ERROR"), "<storage>local</storage>", "<storage>ftp</storage>", 1)
	d.Run = failRunner(d.Run, nil, map[string]runner.Result{"pmm-dumps": dumpXML(bad)})
	f, _ := Backups{}.Collect(context.Background(), d)
	if f["offsite_copy"] != false {
		t.Errorf("offsite_copy = %v", f["offsite_copy"])
	}
}
