package collectors

import (
	"context"
	"encoding/xml"
	"io/fs"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"agent/internal/collect"
	"agent/internal/procmem"
)

// Database reports the MariaDB/MySQL server: version, key indicators and
// the Performance Booster settings next to the current ones.
type Database struct{}

func (Database) Name() string               { return "database" }
func (Database) Applies(e collect.Env) bool { return e.HasMariaDB && !(e.OtherPanel && !e.HasPlesk) }

func (Database) Collect(ctx context.Context, d collect.Deps) (map[string]any, error) {
	f := map[string]any{}
	prefix := ""
	if !hasPlesk(d) {
		f["panel"] = "none"
		prefix = localDB(d)
	}
	out, err := run(ctx, d, prefix+"db-version")
	if err != nil {
		return f, err
	}
	v := strings.TrimSpace(string(out))
	f["engine"] = "MySQL"
	if strings.Contains(v, "MariaDB") {
		f["engine"] = "MariaDB"
	}
	f["engine_version"] = regexp.MustCompile(`^\d+\.\d+\.\d+`).FindString(v)
	st := tabPairs(run2(ctx, d, prefix+"db-status"))
	setInt(f, "uptime_s", st["Uptime"])
	setInt(f, "max_used_connections", st["Max_used_connections"])
	setInt(f, "slow_queries", st["Slow_queries"])
	req, e1 := strconv.Atoi(st["Innodb_buffer_pool_read_requests"])
	reads, e2 := strconv.Atoi(st["Innodb_buffer_pool_reads"])
	if e1 == nil && e2 == nil && req > 0 && reads <= req { // just started, the counters mean nothing
		f["buffer_pool_hit_ratio"] = round4(1 - float64(reads)/float64(req))
	}
	tmp, e1 := strconv.Atoi(st["Created_tmp_tables"])
	disk, e2 := strconv.Atoi(st["Created_tmp_disk_tables"])
	if e1 == nil && e2 == nil && tmp > 0 {
		f["tmp_disk_ratio"] = round4(float64(disk) / float64(tmp))
	}
	vars := tabPairs(run2(ctx, d, prefix+"db-variables"))
	if v, ok := vars["slow_query_log"]; ok {
		f["slow_query_log"] = v == "ON"
	}
	setInt(f, "max_connections", vars["max_connections"])
	setInt(f, "flush_log_at_trx_commit", vars["innodb_flush_log_at_trx_commit"])
	if bp, err := strconv.Atoi(vars["innodb_buffer_pool_size"]); err == nil {
		f["buffer_pool_mb"] = bp / (1 << 20)
	}
	if m := dbMemory(vars); m != nil {
		dbUID := procmem.NoUID
		if u, ok := passwdUIDs(d.FS)["mysql"]; ok {
			dbUID = u
		}
		if snap := procmem.Scan(d.FS, nil, dbUID); snap.Status == "ok" && snap.DBRSSMB > 0 {
			m["rss_mb"] = snap.DBRSSMB
		}
		f["memory"] = m
	}
	// A failed query is unknown, never "no table".
	if out, err := run(ctx, d, prefix+"db-engines"); err == nil {
		eng := map[string]any{}
		for k, v := range tabPairs(out) {
			setInt(eng, k, v)
		}
		f["tables_by_engine"] = eng
	}
	out, err = run(ctx, d, prefix+"db-empty-passwords")
	if err != nil {
		out, err = run(ctx, d, prefix+"db-empty-passwords-mysql")
	}
	if err == nil {
		setInt(f, "users_without_password", string(out))
	}
	if prefix != "" {
		return f, nil
	}
	if out, err := run(ctx, d, "perf-db"); err == nil {
		f["perf_booster_db"] = parsePerfDB(out)
	}
	return f, nil
}

// localDB chooses the client of a server without Plesk: "mariadb", or "mysql"
// on MySQL and older MariaDB. Both connect as root through the local socket.
func localDB(d collect.Deps) string {
	if _, err := fs.Stat(d.FS, "usr/bin/mariadb"); err == nil {
		return "mariadb-"
	}
	return "mysql-"
}

// setInt stores v as an integer only when it parses; a value that cannot be
// read is left out rather than reported as zero.
func setInt(m map[string]any, k, v string) {
	if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
		m[k] = n
	}
}

// run2 returns the output of a command, or nil when it failed: the values
// read from it are then left out one by one (setInt), never set to zero.
func run2(ctx context.Context, d collect.Deps, id string) []byte {
	out, err := run(ctx, d, id)
	if err != nil {
		return nil
	}
	return out
}

func tabPairs(b []byte) map[string]string {
	m := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(l, "\t"); ok {
			m[k] = strings.TrimSpace(v)
		}
	}
	return m
}

// Global and per-connection buffers of MariaDB/MySQL (MariaDB "Memory
// Allocation"): the per-connection part is what each open connection may add.
var (
	dbGlobalBuffers     = []string{"key_buffer_size", "aria_pagecache_buffer_size", "innodb_log_buffer_size", "query_cache_size"}
	dbConnectionBuffers = []string{"sort_buffer_size", "read_buffer_size", "read_rnd_buffer_size", "join_buffer_size", "thread_stack", "binlog_cache_size"}
)

// dbMemory sums the buffers; nil when the buffer pool size is unknown. A
// buffer that the server does not report (MySQL has no Aria) counts as zero.
func dbMemory(vars map[string]string) map[string]any {
	bp, err := strconv.ParseInt(vars["innodb_buffer_pool_size"], 10, 64)
	if err != nil || bp < 0 {
		return nil
	}
	sum := func(names []string) (int64, bool) {
		var t int64
		seen := false
		for _, n := range names {
			if v, err := strconv.ParseInt(vars[n], 10, 64); err == nil && v >= 0 {
				t += v
				seen = true
			}
		}
		return t, seen
	}
	m := map[string]any{"buffer_pool_mb": int(bp >> 20)}
	if g, ok := sum(dbGlobalBuffers); ok {
		m["other_global_mb"] = int(g >> 20)
	}
	if c, ok := sum(dbConnectionBuffers); ok {
		m["per_connection_kb"] = int(c >> 10)
	}
	return m
}

func round4(x float64) float64 { return math.Round(x*10000) / 10000 }

// parsePerfDB reads the table of "performance-booster db:list-settings".
func parsePerfDB(b []byte) []any {
	var out []any
	for _, l := range strings.Split(string(b), "\n") {
		fl := strings.Fields(l)
		if len(fl) < 3 || strings.HasPrefix(fl[0], "-") || fl[0] == "Name" {
			continue
		}
		// Columns: name, previous (often empty), current, optimal.
		out = append(out, map[string]any{"setting": fl[0], "current": fl[len(fl)-2], "recommended": fl[len(fl)-1]})
	}
	return out
}

// Backups reports the Plesk backup schedules and the dumps in local storage.
type Backups struct {
	Now func() time.Time
}

func (Backups) Name() string               { return "backups" }
func (Backups) Applies(e collect.Env) bool { return e.HasPlesk || !e.OtherPanel }

var dayRe = regexp.MustCompile(`^[1-9]\d{3}-\d{2}-\d{2}$`)

var scheduleRe = regexp.MustCompile(`^\s*(true|false)\s+(\S+)\s+(\S+)\s+(\d{4}-\d{2}-\d{2} \d{2}:\d{2})?:?\d*\s*(\S+)\s+(\S+)\s+(\S+)\s+(\d+)\s*$`)

func (b Backups) Collect(ctx context.Context, d collect.Deps) (map[string]any, error) {
	now := time.Now
	if b.Now != nil {
		now = b.Now
	}
	if !hasPlesk(d) {
		return plainBackups(ctx, d, now())
	}
	f := map[string]any{}
	var notes []string
	if s, ok := backupSchedules(ctx, d); ok {
		f["schedules"] = s
	} else {
		notes = append(notes, "backup schedules could not be read") // left out: unknown
	}
	if r, ok := remoteBackup(ctx, d, now()); ok {
		f["remote_backup"] = r
	} else {
		notes = append(notes, "remote backups could not be read")
	}
	// Backups scheduled by resellers, customers or subscriptions are counted only.
	if out, err := run(ctx, d, "backup-other-levels"); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(out))); err == nil && n >= 0 {
			f["other_level_schedules"] = n
		}
	}
	// When Plesk last started one of them: not a proof that it succeeded.
	if out, err := run(ctx, d, "backup-other-last"); err == nil {
		if day := strings.TrimSpace(string(out)); dayRe.MatchString(day) {
			f["other_level_last_run"] = day
		}
	}
	dumps, latest, offsite, ok := backupDumps(ctx, d, now().Location())
	if !ok {
		// Never "no backup" or "no offsite copy" when the list was not read.
		return f, collect.Partial(append(notes, "backup dumps could not be listed")...)
	}
	f["dumps"], f["offsite_copy"] = dumps, offsite
	if !latest.IsZero() {
		f["latest_dump_age_h"] = int(now().Sub(latest).Hours())
	}
	return f, collect.Partial(notes...)
}

// remoteBackup tells whether a backup was sent to a remote storage (FTP,
// cloud) and the age of the latest one. Plesk updates the date only when the
// backup succeeds (checked on the lab, 2026-12-11); ok is false when it
// cannot be read.
func remoteBackup(ctx context.Context, d collect.Deps, now time.Time) (r map[string]any, ok bool) {
	out, err := run(ctx, d, "backup-last")
	if err != nil {
		return nil, false
	}
	var latest time.Time
	for _, l := range strings.Split(string(out), "\n") {
		param, value, found := strings.Cut(strings.TrimSpace(l), "\t")
		if param == "" || strings.HasPrefix(param, "backup_local_") {
			continue
		}
		t, err := time.Parse("2006-01-02T15:04:05-0700", strings.TrimSpace(value))
		if !found || err != nil {
			return nil, false
		}
		if t.After(latest) {
			latest = t
		}
	}
	if latest.IsZero() {
		return map[string]any{"found": false}, true
	}
	return map[string]any{"found": true, "age_h": int(now.Sub(latest).Hours())}, true
}

// backupSchedules reads "scheduled-backup --list"; ok is false when the
// command failed or a line other than the header cannot be read.
func backupSchedules(ctx context.Context, d collect.Deps) (schedules []any, ok bool) {
	out, err := run(ctx, d, "backup-schedules")
	if err != nil {
		return nil, false
	}
	schedules = []any{}
	for _, l := range strings.Split(string(out), "\n") {
		fl := strings.Fields(l)
		if len(fl) == 0 || fl[0] == "active" {
			continue // blank line or header
		}
		m := scheduleRe.FindStringSubmatch(l)
		if m == nil {
			return nil, false
		}
		ret, _ := strconv.Atoi(m[8])
		schedules = append(schedules, map[string]any{"active": m[1] == "true", "period": m[2], "time": m[3], "last_run": m[4], "storage": m[5], "incremental": m[6] == "true", "full_backup": m[7], "retention": ret})
	}
	return schedules, true
}

// backupDumps reads the dump list of pmmcli, whose dates are in the time zone
// of the server (loc). latest is the last successful backup: a failed one is
// listed but never counts. ok is false when the command failed, its answer
// cannot be parsed or it reports an error.
func backupDumps(ctx context.Context, d collect.Deps, loc *time.Location) (dumps []any, latest time.Time, offsite, ok bool) {
	out, err := run(ctx, d, "pmm-dumps")
	if err != nil {
		return nil, latest, false, false
	}
	var resp struct {
		ErrCode *string `xml:"errcode"`
		Dumps   []struct {
			Created string `xml:"creation-date,attr"`
			IsFull  string `xml:"isFull,attr"`
			Size    int64  `xml:"size,attr"`
			Encrypt string `xml:"encryption-type,attr"`
			Status  struct {
				Dump    string `xml:"dump-status,attr"`
				Process string `xml:"backup-process-status,attr"`
			} `xml:"dump-status"`
			Storages []string `xml:"storages>storage"`
		} `xml:"data>dump-list>dump"`
	}
	if xml.Unmarshal(out, &resp) != nil || resp.ErrCode == nil || strings.TrimSpace(*resp.ErrCode) != "0" {
		return nil, latest, false, false
	}
	dumps = []any{}
	for _, dmp := range resp.Dumps {
		t, err := time.ParseInLocation("0601021504", dmp.Created, loc)
		storage := strings.Join(dmp.Storages, ",")
		if storage != "local" && storage != "" && dmp.Status.Dump == "OK" {
			offsite = true
		}
		if err == nil && dmp.Status.Dump == "OK" && t.After(latest) {
			latest = t
		}
		dumps = append(dumps, map[string]any{"created": t.Format("2006-01-02 15:04"), "full": dmp.IsFull == "true", "status": dmp.Status.Dump, "process_status": dmp.Status.Process, "storage": storage, "size_mb": dmp.Size >> 20, "encrypted": dmp.Encrypt != "" && dmp.Encrypt != "none"})
	}
	return dumps, latest, offsite, true
}
