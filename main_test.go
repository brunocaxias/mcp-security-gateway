package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestGatewayProcess(t *testing.T) {
	for index, arg := range os.Args {
		if arg == "--" {
			if err := run(context.Background(), os.Args[index+1:]); err != nil {
				os.Stderr.WriteString(err.Error() + "\n")
				os.Exit(1)
			}
			os.Exit(0)
		}
	}
}

func TestPilot(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	db, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	path := filepath.Join(dir, "policy.json")
	p := policy{Server: "test", Command: os.Args[0], Args: []string{"-test.run=^TestGatewayProcess$", "--", "demo"}, Tools: map[string]rule{
		"lookup": {Action: "allow"}, "read_private": {Action: "approve", ReviewFields: []string{"topic"}}, "read_hidden": {Action: "block"},
	}}
	writePolicy := func() {
		data, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writePolicy()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	connect := func() *mcp.ClientSession {
		t.Helper()
		client := mcp.NewClient(&mcp.Implementation{Name: "pilot-test", Version: "1"}, nil)
		transport := &mcp.CommandTransport{Command: exec.CommandContext(ctx, os.Args[0], "-test.run=^TestGatewayProcess$", "--", "serve", dir, path)}
		transport.Command.Stderr = os.Stderr
		session, err := client.Connect(ctx, transport, nil)
		if err != nil {
			t.Fatal(err)
		}
		return session
	}
	initial := connect()
	initialCatalog, err := initial.ListTools(ctx, nil)
	if err != nil || len(initialCatalog.Tools) != 0 {
		t.Fatalf("unconfirmed tools must be hidden, got %v (%v)", initialCatalog, err)
	}
	if err := initial.Close(); err != nil {
		t.Fatal(err)
	}
	rows, err := db.Query("SELECT server,tool,digest FROM tool_candidates ORDER BY tool")
	if err != nil {
		t.Fatal(err)
	}
	type candidate struct{ server, tool, digest string }
	var candidates []candidate
	for rows.Next() {
		var item candidate
		if err := rows.Scan(&item.server, &item.tool, &item.digest); err != nil {
			t.Fatal(err)
		}
		candidates = append(candidates, item)
	}
	rows.Close()
	for _, item := range candidates {
		if err := confirmTool(db, item.server, item.tool, item.digest); err != nil {
			t.Fatal(err)
		}
	}
	if len(candidates) != 2 {
		t.Fatalf("expected two confirmation candidates, got %d", len(candidates))
	}
	session := connect()
	defer session.Close()
	catalog, err := session.ListTools(ctx, nil)
	if err != nil || len(catalog.Tools) != 2 {
		t.Fatalf("expected two visible tools, got %v (%v)", catalog, err)
	}
	type outcome struct {
		result *mcp.CallToolResult
		err    error
	}
	call := func(tool string, args any) outcome {
		result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
		return outcome{result, err}
	}
	want := func(got outcome, failed bool, message string) {
		t.Helper()
		if got.err != nil || got.result == nil || got.result.IsError != failed {
			t.Fatalf("unexpected call result: %+v", got)
		}
		if content, ok := got.result.Content[0].(*mcp.TextContent); !ok || !strings.Contains(content.Text, message) {
			t.Fatalf("unexpected response: %+v", got.result)
		}
	}
	args := map[string]any{"topic": "gardens"}
	want(call("lookup", args), false, "gardens")
	want(call("lookup", map[string]any{"topic": 5}), true, "invalid")
	want(call("read_hidden", args), true, "blocked")
	want(call("unknown", args), true, "blocked")

	pending := func() (int64, <-chan outcome) {
		t.Helper()
		results := make(chan outcome, 1)
		go func() { results <- call("read_private", args) }()
		for range 100 {
			var id int64
			err := db.QueryRow("SELECT id FROM calls WHERE state='pending'").Scan(&id)
			if err == nil {
				return id, results
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("approval was not queued")
		return 0, nil
	}
	id, results := pending()
	if ok, err := change(db, id, "pending", "denied", true); !ok || err != nil {
		t.Fatalf("deny: %v %v", ok, err)
	}
	want(<-results, true, "denied")
	id, results = pending()
	var workers sync.WaitGroup
	approvals := make(chan bool, 8)
	for range cap(approvals) {
		workers.Go(func() {
			ok, err := change(db, id, "pending", "approved", true)
			if err != nil {
				t.Errorf("approve: %v", err)
			}
			approvals <- ok
		})
	}
	workers.Wait()
	close(approvals)
	count := 0
	for approved := range approvals {
		if approved {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("wanted one approval, got %d", count)
	}
	want(<-results, false, "gardens")

	id, results = pending()
	p.Tools["read_private"] = rule{Action: "block"}
	writePolicy()
	if ok, err := change(db, id, "pending", "approved", true); !ok || err != nil {
		t.Fatalf("approve after policy change: %v %v", ok, err)
	}
	want(<-results, true, "policy_changed")

	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE calls SET state='dispatching' WHERE id=?", id); err != nil {
		t.Fatal(err)
	}
	session = connect()
	defer session.Close()
	var state string
	if err := db.QueryRow("SELECT state FROM calls WHERE id=?", id).Scan(&state); err != nil || state != "indeterminate" {
		t.Fatalf("recovery: %s %v", state, err)
	}
	if _, err := db.Exec("DROP TABLE audit"); err != nil {
		t.Fatal(err)
	}
	want(call("lookup", args), true, "Audit unavailable")
}

func TestExpiredDecision(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	db, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	result, err := db.Exec("INSERT INTO calls(session,server,tool,rule,policy,state,summary,deadline) VALUES('s','demo','read','approve','p','pending','{}',1)")
	if err != nil {
		t.Fatal(err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := change(db, id, "pending", "approved", true); ok || err != nil {
		t.Fatalf("expired approval: %v %v", ok, err)
	}
	g := gateway{db: db}
	if state, err := g.wait(context.Background(), id, time.Unix(0, 0)); err != nil || state != "expired" {
		t.Fatalf("expiration: %s %v", state, err)
	}
}
