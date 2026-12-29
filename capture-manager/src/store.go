package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "github.com/lib/pq"
	_ "modernc.org/sqlite"
)

type databaseConfig struct {
	Kind, Path, Host, Port, Database, User, Password, SSLMode string
}

type store struct{ *sql.DB }

type flow struct {
	ID              int64             `json:"id"`
	DeviceID        int64             `json:"device_id"`
	Host            string            `json:"host"`
	CreatedAt       int64             `json:"created_at"`
	Method          string            `json:"method"`
	Path            string            `json:"path"`
	Status          int               `json:"status"`
	RequestHeaders  map[string]string `json:"request_headers"`
	ResponseHeaders map[string]string `json:"response_headers"`
	RequestBody     string            `json:"request_body"`
	ResponseBody    string            `json:"response_body"`
	Fixture         bool              `json:"fixture"`
	Decrypted       bool              `json:"decrypted"`
}

type scriptRun struct {
	ID        int64  `json:"id"`
	ScriptID  int64  `json:"script_id"`
	FlowID    int64  `json:"flow_id"`
	OK        bool   `json:"ok"`
	Result    string `json:"result"`
	Error     string `json:"error,omitempty"`
	CreatedAt int64  `json:"created_at"`
}

const schema = `
CREATE TABLE IF NOT EXISTS devices (id %s, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS scripts (id %s, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS script_store (
    script_id BIGINT NOT NULL REFERENCES scripts(id) ON DELETE CASCADE,
    store_key TEXT NOT NULL, store_value TEXT NOT NULL, PRIMARY KEY(script_id,store_key)
);
CREATE TABLE IF NOT EXISTS flows (
    id %s, device_id BIGINT NOT NULL, host TEXT NOT NULL, created_at BIGINT NOT NULL,
    method TEXT NOT NULL, path TEXT NOT NULL, status INTEGER NOT NULL,
    request_headers TEXT NOT NULL, response_headers TEXT NOT NULL,
    request_body TEXT NOT NULL, response_body TEXT NOT NULL,
    fixture BOOLEAN NOT NULL DEFAULT FALSE, decrypted BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE TABLE IF NOT EXISTS script_runs (
    id %s, script_id BIGINT NOT NULL, flow_id BIGINT NOT NULL,
    ok BOOLEAN NOT NULL, result TEXT NOT NULL, error TEXT NOT NULL DEFAULT '', created_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS flows_created_at_idx ON flows(created_at);
CREATE INDEX IF NOT EXISTS script_runs_created_at_idx ON script_runs(created_at);
CREATE INDEX IF NOT EXISTS script_runs_script_idx ON script_runs(script_id,id);`

func (cfg databaseConfig) validate() error {
	switch cfg.Kind {
	case "sqlite":
		if !filepath.IsAbs(cfg.Path) || cfg.Path == "/" || filepath.Clean(cfg.Path) != cfg.Path || strings.ContainsRune(cfg.Path, 0) {
			return errors.New("invalid SQLite path")
		}
	case "postgres":
		if cfg.Host == "" || strings.ContainsAny(cfg.Host, "/?#@ \t\r\n") || cfg.Database == "" || cfg.User == "" || !validPort(cfg.Port) ||
			(cfg.SSLMode != "verify-full" && cfg.SSLMode != "disable") {
			return errors.New("invalid PostgreSQL settings")
		}
	default:
		return errors.New("unsupported database")
	}
	return nil
}

func openStore(ctx context.Context, cfg databaseConfig) (*store, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	var dsn, primary string
	switch cfg.Kind {
	case "sqlite":
		if err := os.MkdirAll(filepath.Dir(cfg.Path), 0700); err != nil {
			return nil, err
		}
		location := url.URL{Scheme: "file", Path: cfg.Path}
		dsn = location.String() + "?_pragma=busy_timeout(3000)&_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)"
		primary = "INTEGER PRIMARY KEY AUTOINCREMENT"
	case "postgres":
		location := url.URL{Scheme: "postgres", Host: net.JoinHostPort(cfg.Host, cfg.Port),
			User: url.UserPassword(cfg.User, cfg.Password), Path: "/" + cfg.Database,
			RawQuery: "connect_timeout=4&sslmode=" + cfg.SSLMode}
		if _, err := os.Stat(postgresCAPath); err == nil && cfg.SSLMode == "verify-full" {
			location.RawQuery += "&sslrootcert=" + url.QueryEscape(postgresCAPath)
		}
		dsn = location.String()
		primary = "BIGSERIAL PRIMARY KEY"
	}
	db, err := sql.Open(cfg.Kind, dsn)
	if err != nil {
		return nil, errors.New("database open failed")
	}
	if cfg.Kind == "sqlite" {
		db.SetMaxOpenConns(1)
	} else {
		db.SetMaxOpenConns(4)
	}
	service := &store{db}
	if _, err = db.ExecContext(ctx, fmt.Sprintf(schema, primary, primary, primary, primary)); err != nil {
		db.Close()
		return nil, errors.New("database initialization failed")
	}
	columns, err := flowColumns(ctx, db, cfg.Kind)
	if err != nil {
		db.Close()
		return nil, errors.New("database initialization failed")
	}
	for name, definition := range map[string]string{
		"method":           "TEXT NOT NULL DEFAULT ''",
		"path":             "TEXT NOT NULL DEFAULT ''",
		"status":           "INTEGER NOT NULL DEFAULT 0",
		"request_headers":  "TEXT NOT NULL DEFAULT ''",
		"response_headers": "TEXT NOT NULL DEFAULT ''",
		"request_body":     "TEXT NOT NULL DEFAULT ''",
		"response_body":    "TEXT NOT NULL DEFAULT ''",
		"fixture":          "BOOLEAN NOT NULL DEFAULT FALSE",
		"decrypted":        "BOOLEAN NOT NULL DEFAULT FALSE",
	} {
		if columns[name] {
			continue
		}
		if _, err = db.ExecContext(ctx, "ALTER TABLE flows ADD COLUMN "+name+" "+definition); err != nil {
			db.Close()
			return nil, errors.New("database initialization failed")
		}
	}
	scriptColumns, err := runColumns(ctx, db, cfg.Kind)
	if err != nil {
		db.Close()
		return nil, errors.New("database initialization failed")
	}
	for name, definition := range map[string]string{
		"error": "TEXT NOT NULL DEFAULT ''",
	} {
		if scriptColumns[name] {
			continue
		}
		if _, err = db.ExecContext(ctx, "ALTER TABLE script_runs ADD COLUMN "+name+" "+definition); err != nil {
			db.Close()
			return nil, errors.New("database initialization failed")
		}
	}
	return service, nil
}

func flowColumns(ctx context.Context, db *sql.DB, kind string) (map[string]bool, error) {
	query := "PRAGMA table_info(flows)"
	if kind == "postgres" {
		query = "SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='flows'"
	}
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	columns := map[string]bool{}
	for rows.Next() {
		var name string
		if kind == "postgres" {
			if err := rows.Scan(&name); err != nil {
				return nil, err
			}
		} else {
			var cid, notNull, primaryKey int
			var columnType string
			var defaultValue sql.NullString
			if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
				return nil, err
			}
		}
		columns[strings.ToLower(name)] = true
	}
	return columns, rows.Err()
}

func runColumns(ctx context.Context, db *sql.DB, kind string) (map[string]bool, error) {
	query := "PRAGMA table_info(script_runs)"
	if kind == "postgres" {
		query = "SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='script_runs'"
	}
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	columns := map[string]bool{}
	for rows.Next() {
		var name string
		if kind == "postgres" {
			if err := rows.Scan(&name); err != nil {
				return nil, err
			}
		} else {
			var cid, notNull, primaryKey int
			var columnType string
			var defaultValue sql.NullString
			if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
				return nil, err
			}
		}
		columns[strings.ToLower(name)] = true
	}
	return columns, rows.Err()
}

func (db *store) transaction(ctx context.Context, perform func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = perform(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func loadRecords[record any](ctx context.Context, db *store, table string) (map[int64]record, error) {
	rows, err := db.QueryContext(ctx, "SELECT id,data FROM "+table+" ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make(map[int64]record)
	for rows.Next() {
		var id int64
		var text string
		var item record
		if err := rows.Scan(&id, &text); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(text), &item); err != nil {
			return nil, err
		}
		items[id] = item
	}
	return items, rows.Err()
}

func (db *store) save(ctx context.Context, table string, id int64, value any) (int64, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return 0, err
	}
	if id == 0 {
		err = db.QueryRowContext(ctx, "INSERT INTO "+table+"(data) VALUES($1) RETURNING id", string(data)).Scan(&id)
	} else {
		err = db.QueryRowContext(ctx, "UPDATE "+table+" SET data=$1 WHERE id=$2 RETURNING id", string(data), id).Scan(&id)
	}
	return id, err
}

func (db *store) remove(ctx context.Context, table string, id int64) error {
	return db.QueryRowContext(ctx, "DELETE FROM "+table+" WHERE id=$1 RETURNING id", id).Scan(&id)
}

func limit(count int) int {
	if count <= 0 {
		return 50
	}
	return min(count, 500)
}

func (db *store) flows(ctx context.Context, args request) ([]flow, error) {
	conditions := []string{"1=1"}
	values := []any{}
	add := func(clause string, value any) {
		values = append(values, value)
		conditions = append(conditions, clause+fmt.Sprintf("$%d", len(values)))
	}
	if args.FlowID != 0 {
		add("id=", args.FlowID)
	}
	if args.DeviceID != 0 {
		add("device_id=", args.DeviceID)
	}
	if args.Host != "" {
		add("host=", canonical(args.Host))
	}
	for _, bound := range []struct{ value, clause string }{{args.From, "created_at>="}, {args.To, "created_at<="}} {
		if bound.value != "" {
			stamp, err := time.Parse(time.RFC3339, bound.value)
			if err != nil {
				return nil, invalid("expected RFC3339 timestamp")
			}
			add(bound.clause, stamp.UnixMilli())
		}
	}
	columns := "id,device_id,host,created_at,method,path,status,request_headers,response_headers,substr(request_body,1,2048),substr(response_body,1,2048),fixture,decrypted"
	if args.FlowID != 0 {
		columns = "id,device_id,host,created_at,method,path,status,request_headers,response_headers,request_body,response_body,fixture,decrypted"
	}
	query := `SELECT ` + columns + ` FROM flows WHERE ` + strings.Join(conditions, " AND ")
	rows, err := db.QueryContext(ctx, query+fmt.Sprintf(" ORDER BY id DESC LIMIT %d", limit(args.Limit)), values...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []flow{}
	for rows.Next() {
		var requestHeaders, responseHeaders string
		item := flow{RequestHeaders: map[string]string{}, ResponseHeaders: map[string]string{}}
		if err := rows.Scan(&item.ID, &item.DeviceID, &item.Host, &item.CreatedAt, &item.Method, &item.Path,
			&item.Status, &requestHeaders, &responseHeaders, &item.RequestBody, &item.ResponseBody,
			&item.Fixture, &item.Decrypted); err != nil {
			return nil, err
		}
		json.Unmarshal([]byte(requestHeaders), &item.RequestHeaders)
		json.Unmarshal([]byte(responseHeaders), &item.ResponseHeaders)
		result = append(result, item)
	}
	return result, rows.Err()
}

func (db *store) insertFlow(ctx context.Context, item *flow) error {
	// Binary bodies must not fail the insert (and skip scripts): store a
	// valid-UTF8 rendering, like mitmproxy showing raw bytes lossily.
	item.RequestBody = strings.ToValidUTF8(item.RequestBody, "�")
	item.ResponseBody = strings.ToValidUTF8(item.ResponseBody, "�")
	item.Path = strings.ToValidUTF8(item.Path, "�")
	item.Host = strings.ToValidUTF8(item.Host, "�")
	item.Method = strings.ToValidUTF8(item.Method, "�")
	requestHeaders, _ := json.Marshal(item.RequestHeaders)
	responseHeaders, _ := json.Marshal(item.ResponseHeaders)
	return db.QueryRowContext(ctx, `INSERT INTO flows
		(device_id,host,created_at,method,path,status,request_headers,response_headers,request_body,response_body,fixture,decrypted)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING id`, item.DeviceID, item.Host, item.CreatedAt,
		item.Method, item.Path, item.Status, strings.ToValidUTF8(string(requestHeaders), "�"), strings.ToValidUTF8(string(responseHeaders), "�"),
		item.RequestBody, item.ResponseBody, item.Fixture, item.Decrypted).Scan(&item.ID)
}

func (db *store) runs(ctx context.Context, scriptID int64, count int) ([]scriptRun, error) {
	query := `SELECT id,script_id,flow_id,ok,result,error,created_at FROM script_runs`
	var args []any
	if scriptID > 0 {
		query += " WHERE script_id=$1"
		args = append(args, scriptID)
	}
	rows, err := db.QueryContext(ctx, query+fmt.Sprintf(" ORDER BY id DESC LIMIT %d", limit(count)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []scriptRun{}
	for rows.Next() {
		var run scriptRun
		if err := rows.Scan(&run.ID, &run.ScriptID, &run.FlowID, &run.OK, &run.Result, &run.Error, &run.CreatedAt); err != nil {
			return nil, err
		}
		result = append(result, run)
	}
	return result, rows.Err()
}

func (db *store) readValue(ctx context.Context, id int64, key string) (string, error) {
	var value string
	err := db.QueryRowContext(ctx, `SELECT store_value FROM script_store WHERE script_id=$1 AND store_key=$2`, id, key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return value, err
}

func (db *store) record(ctx context.Context, run scriptRun, writes map[string]string) error {
	return db.transaction(ctx, func(tx *sql.Tx) error {
		if run.OK && len(writes) != 0 {
			for key, value := range writes {
				_, err := tx.ExecContext(ctx, `INSERT INTO script_store(script_id,store_key,store_value)
                    SELECT id,$2,$3 FROM scripts WHERE id=$1
                    ON CONFLICT(script_id,store_key) DO UPDATE SET store_value=excluded.store_value`, run.ScriptID, key, value)
				if err != nil {
					return err
				}
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO script_runs(script_id,flow_id,ok,result,error,created_at) VALUES($1,$2,$3,$4,$5,$6)`,
			run.ScriptID, run.FlowID, run.OK, run.Result, run.Error, run.CreatedAt)
		return err
	})
}

func (db *store) prune(ctx context.Context, days int) error {
	if days < 1 || days > 3650 {
		return invalid("invalid retention period")
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -days).UnixMilli()
	return db.transaction(ctx, func(tx *sql.Tx) error {
		for _, table := range []string{"script_runs", "flows"} {
			if _, err := tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE created_at < $1", cutoff); err != nil {
				return err
			}
		}
		return nil
	})
}
