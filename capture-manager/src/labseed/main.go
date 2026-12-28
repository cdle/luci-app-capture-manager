// Command labseed inserts synthetic rows into a disposable acceptance-test
// SQLite database for LuCI DOM checks. It is not part of the packaged service.
package main

import (
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	_ "modernc.org/sqlite"
)

func main() {
	dbPath := flag.String("db", "", "SQLite database path")
	deviceID := flag.Int64("device-id", 1, "existing device id")
	scriptID := flag.Int64("script-id", 1, "existing script id")
	flag.Parse()
	if *dbPath == "" {
		fmt.Fprintln(os.Stderr, "--db is required")
		os.Exit(2)
	}
	db, err := sql.Open("sqlite", "file:"+*dbPath+"?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer db.Close()
	now := time.Now().UnixMilli()
	requestHeaders, _ := json.Marshal(map[string]string{
		"cookie": "session=synthetic-ui-cookie",
		"accept": "application/json",
	})
	responseHeaders, _ := json.Marshal(map[string]string{
		"content-type": "application/json",
		"x-lab":        "synthetic",
	})
	var flowID int64
	if err := db.QueryRow(`INSERT INTO flows
		(device_id,host,created_at,method,path,status,request_headers,response_headers,request_body,response_body,fixture,decrypted)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING id`,
		*deviceID, "synthetic.example.test", now, "POST", "/api/beans?source=ui", 200,
		string(requestHeaders), string(responseHeaders), `{"probe":"synthetic-request"}`,
		`{"beans":4242,"source":"synthetic-response"}`, true, true).Scan(&flowID); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var runID int64
	if *scriptID > 0 {
		if err := db.QueryRow(`INSERT INTO script_runs
			(script_id,flow_id,ok,result,error,created_at) VALUES($1,$2,$3,$4,$5,$6) RETURNING id`,
			*scriptID, flowID, true, "synthetic-ui-result", "", now).Scan(&runID); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if _, err := db.Exec(`INSERT INTO script_runs
			(script_id,flow_id,ok,result,error,created_at) VALUES($1,$2,$3,$4,$5,$6)`,
			*scriptID, flowID, false, "", "synthetic-ui-error", now+1); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"flow_id": flowID, "run_id": runID})
}
