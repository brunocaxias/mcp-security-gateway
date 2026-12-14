package main

import (
	"database/sql"
	"errors"
	"fmt"
	"regexp"
)

var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func migratePins(db *sql.DB) error {
	rows, err := db.Query("PRAGMA table_info(tool_pins)")
	if err != nil {
		return err
	}
	hasConfirmed := false
	for rows.Next() {
		var cid int
		var name, kind string
		var notNull int
		var defaultValue any
		var primaryKey int
		if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primaryKey); err != nil {
			rows.Close()
			return err
		}
		hasConfirmed = hasConfirmed || name == "confirmed"
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if !hasConfirmed {
		// Rows created by older versions were automatic first-use pins. They are
		// deliberately migrated as unconfirmed and can never authorize a tool.
		if _, err := db.Exec("ALTER TABLE tool_pins ADD COLUMN confirmed INTEGER NOT NULL DEFAULT 0"); err != nil {
			return err
		}
	}
	_, err = db.Exec(`CREATE TABLE IF NOT EXISTS tool_candidates (
 server TEXT NOT NULL, tool TEXT NOT NULL, digest TEXT NOT NULL,
 observed_at TEXT NOT NULL, PRIMARY KEY(server,tool)
 )`)
	return err
}

func observeTool(db *sql.DB, server, tool, digest string) (bool, error) {
	if !digestPattern.MatchString(digest) {
		return false, errors.New("invalid tool digest")
	}
	if _, err := db.Exec(`INSERT INTO tool_candidates(server,tool,digest,observed_at)
 VALUES(?,?,?,strftime('%Y-%m-%dT%H:%M:%fZ','now'))
 ON CONFLICT(server,tool) DO UPDATE SET digest=excluded.digest,observed_at=excluded.observed_at`, server, tool, digest); err != nil {
		return false, err
	}
	var pinned string
	var confirmed int
	err := db.QueryRow("SELECT digest,confirmed FROM tool_pins WHERE server=? AND tool=?", server, tool).Scan(&pinned, &confirmed)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil && confirmed == 1 && pinned == digest, err
}

func confirmTool(db *sql.DB, server, tool, digest string) error {
	if server == "" || tool == "" || !digestPattern.MatchString(digest) {
		return errors.New("confirmation requires server, tool, and the exact 64-character lowercase observed digest")
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var observed string
	if err := tx.QueryRow("SELECT digest FROM tool_candidates WHERE server=? AND tool=?", server, tool).Scan(&observed); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return errors.New("no observed tool definition matches that server and tool")
		}
		return err
	}
	if digest != observed {
		return fmt.Errorf("digest does not match the exact observed digest %s", observed)
	}
	if _, err := tx.Exec(`INSERT INTO tool_pins(server,tool,digest,confirmed) VALUES(?,?,?,1)
 ON CONFLICT(server,tool) DO UPDATE SET digest=excluded.digest,confirmed=1`, server, tool, digest); err != nil {
		return err
	}
	return tx.Commit()
}

const pinsQuery = `SELECT c.server,c.tool,c.digest AS observed_digest,
 CASE WHEN p.confirmed=1 THEN p.digest ELSE NULL END AS confirmed_digest,
 CASE WHEN p.confirmed=1 AND p.digest=c.digest THEN 1 ELSE 0 END AS active,
 c.observed_at
 FROM tool_candidates c LEFT JOIN tool_pins p ON p.server=c.server AND p.tool=c.tool
 ORDER BY c.server,c.tool`
