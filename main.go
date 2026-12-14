package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	_ "modernc.org/sqlite"
)

const (
	approvalWindow  = 60 * time.Second
	executionWindow = 15 * time.Second
	argumentLimit   = 16 * 1024
	outputLimit     = 256 * 1024
)

type rule struct {
	Action       string   `json:"action"`
	ReviewFields []string `json:"review_fields,omitempty"`
}

var environmentName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

type policy struct {
	Server      string          `json:"server"`
	Command     string          `json:"command"`
	Args        []string        `json:"args"`
	Directory   string          `json:"directory,omitempty"`
	EnvFromHost []string        `json:"env_from_host,omitempty"`
	Tools       map[string]rule `json:"tools"`
}

func loadPolicy(path string) (policy, [32]byte, error) {
	var p policy
	data, err := os.ReadFile(path)
	if err != nil {
		return p, [32]byte{}, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&p); err != nil {
		return p, [32]byte{}, err
	}
	if decoder.Decode(new(any)) != io.EOF || p.Server == "" || !filepath.IsAbs(p.Command) {
		return p, [32]byte{}, errors.New("invalid policy: expected one object, a server name and an absolute command path")
	}
	if p.Directory != "" && !filepath.IsAbs(p.Directory) {
		return p, [32]byte{}, errors.New("upstream directory must be absolute")
	}
	for _, name := range p.EnvFromHost {
		if !environmentName.MatchString(name) {
			return p, [32]byte{}, errors.New("invalid upstream environment variable name")
		}
	}
	for name, rule := range p.Tools {
		if name == "" || !slices.Contains([]string{"allow", "approve", "block"}, rule.Action) {
			return p, [32]byte{}, errors.New("invalid tool rule")
		}
	}
	return p, sha256.Sum256(data), nil
}

func openStore(dir string) (*sql.DB, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errors.New("state directory must be owned by the operator with permissions 0700")
	}
	location := url.URL{Scheme: "file", Path: filepath.Join(dir, "gateway.sqlite"), RawQuery: "_pragma=busy_timeout(3000)&_pragma=synchronous(FULL)&_pragma=secure_delete(ON)"}
	db, err := sql.Open("sqlite", location.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	_, err = db.Exec(`
 CREATE TABLE IF NOT EXISTS tool_pins (
 server TEXT NOT NULL, tool TEXT NOT NULL, digest TEXT NOT NULL, PRIMARY KEY(server,tool)
 );
 CREATE TABLE IF NOT EXISTS calls (
 id INTEGER PRIMARY KEY, session TEXT NOT NULL, server TEXT NOT NULL, tool TEXT NOT NULL,
 rule TEXT NOT NULL, policy TEXT NOT NULL, state TEXT NOT NULL, summary TEXT NOT NULL, deadline INTEGER NOT NULL
 );
 CREATE TABLE IF NOT EXISTS audit (
 seq INTEGER PRIMARY KEY, call_id INTEGER NOT NULL, at TEXT NOT NULL, state TEXT NOT NULL
 );
 CREATE TRIGGER IF NOT EXISTS audit_insert AFTER INSERT ON calls BEGIN
 INSERT INTO audit(call_id,at,state) VALUES(new.id,strftime('%Y-%m-%dT%H:%M:%fZ','now'),new.state);
 END;
 CREATE TRIGGER IF NOT EXISTS audit_update AFTER UPDATE OF state ON calls WHEN new.state <> old.state BEGIN
 INSERT INTO audit(call_id,at,state) VALUES(new.id,strftime('%Y-%m-%dT%H:%M:%fZ','now'),new.state);
 END;`)
	if err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func change(db *sql.DB, id int64, from, to string, checkDeadline bool) (bool, error) {
	result, err := db.Exec(`UPDATE calls SET state=?, summary=CASE WHEN ?='pending' THEN summary ELSE '{}' END
 WHERE id=? AND state=? AND (NOT ? OR deadline>unixepoch('now','subsec')*1000)`, to, to, id, from, checkDeadline)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count == 1, err
}

func (g *gateway) catalog(ctx context.Context) (map[string]*mcp.Tool, error) {
	catalog := map[string]*mcp.Tool{}
	for tool, err := range g.upstream.Tools(ctx, nil) {
		if err != nil {
			return nil, err
		}
		if _, exists := catalog[tool.Name]; exists {
			return nil, errors.New("duplicate upstream tool")
		}
		if len(catalog) >= 256 {
			return nil, errors.New("upstream catalog too large")
		}
		catalog[tool.Name] = tool
	}
	return catalog, nil
}

type gateway struct {
	db         *sql.DB
	upstream   *mcp.ClientSession
	policy     policy
	revision   [32]byte
	session    string
	policyPath string
	tools      map[string]*mcp.Tool
}

func toolError(message string) *mcp.CallToolResult {
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: message}}}
}

func fingerprint(tool *mcp.Tool) [32]byte {
	data, _ := json.Marshal(tool)
	return sha256.Sum256(data)
}

func validArgs(tool *mcp.Tool, raw json.RawMessage) (map[string]any, bool) {
	if len(raw) == 0 {
		raw = json.RawMessage("{}")
	}
	var args map[string]any
	if len(raw) > argumentLimit || json.Unmarshal(raw, &args) != nil || args == nil {
		return nil, false
	}
	data, err := json.Marshal(tool.InputSchema)
	if err != nil {
		return nil, false
	}
	var schema *jsonschema.Schema
	if json.Unmarshal(data, &schema) != nil || schema == nil {
		return nil, false
	}
	resolved, err := schema.Resolve(nil)
	if err != nil || resolved.Validate(args) != nil {
		return nil, false
	}
	return args, true
}

func reviewSummary(args map[string]any, fields []string) string {
	summary := map[string]any{}
	for _, field := range fields {
		switch value := args[field].(type) {
		case string:
			if len(value) <= 120 {
				summary[field] = value
			}
		case float64, bool:
			summary[field] = value
		}
	}
	result, _ := json.Marshal(summary)
	return string(result)
}

func (g *gateway) call(ctx context.Context, req *mcp.CallToolRequest) *mcp.CallToolResult {
	name := req.Params.Name
	rule := g.policy.Tools[name]
	if rule.Action == "" {
		rule.Action = "block"
	}
	tool := g.tools[name]
	state, summary := "blocked", "{}"
	var args map[string]any
	if tool != nil {
		var valid bool
		args, valid = validArgs(tool, req.Params.Arguments)
		switch {
		case !valid:
			state = "invalid"
		case rule.Action == "approve":
			state = "pending"
			summary = reviewSummary(args, rule.ReviewFields)
		case rule.Action == "allow":
			state = "allowed"
		}
	}
	_, rev, err := loadPolicy(g.policyPath)
	if err != nil || rev != g.revision {
		state, summary = "policy_changed", "{}"
	}
	deadline := time.Now().Add(approvalWindow)
	result, err := g.db.ExecContext(ctx, `INSERT INTO calls(session,server,tool,rule,policy,state,summary,deadline)
 VALUES(?,?,?,?,?,?,?,?)`, g.session, g.policy.Server, name, rule.Action, fmt.Sprintf("%x", g.revision), state, summary, deadline.UnixMilli())
	if err != nil {
		return toolError("Audit unavailable. Call blocked.")
	}
	id, err := result.LastInsertId()
	if err != nil {
		return toolError("Audit unavailable. Call blocked.")
	}

	if state == "pending" {
		var waitErr error
		state, waitErr = g.wait(ctx, id, deadline)
		if waitErr != nil {
			return toolError("Approval unavailable. Call blocked.")
		}
	}
	if state != "allowed" && state != "approved" {
		return toolError(fmt.Sprintf("Gateway decision: %s (request %d)", state, id))
	}

	checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	current, err := g.catalog(checkCtx)
	cancel()
	_, rev, policyErr := loadPolicy(g.policyPath)
	switch {
	case ctx.Err() != nil:
		return g.finish(id, state, "cancelled")
	case policyErr != nil || rev != g.revision:
		return g.finish(id, state, "policy_changed")
	case err != nil:
		return g.finish(id, state, "upstream_unavailable")
	case current[name] == nil || fingerprint(current[name]) != fingerprint(tool):
		return g.finish(id, state, "tool_changed")
	}

	sent, err := change(g.db, id, state, "dispatching", state == "approved")
	if err != nil {
		return toolError("Audit unavailable. Call blocked.")
	}
	if !sent {
		return g.finish(id, state, "expired")
	}
	if ctx.Err() != nil {
		return g.finish(id, "dispatching", "cancelled")
	}
	invokeCtx, cancel := context.WithTimeout(ctx, executionWindow)
	response, err := g.upstream.CallTool(invokeCtx, &mcp.CallToolParams{Name: name, Arguments: args})
	cancel()
	if err != nil || response == nil {
		return g.finish(id, "dispatching", "indeterminate")
	}
	// Suppress upstream metadata, resource links, and active content for the pilot.
	response.Meta = nil
	for _, content := range response.Content {
		if _, ok := content.(*mcp.TextContent); !ok {
			return g.finish(id, "dispatching", "output_blocked")
		}
	}
	encoded, err := json.Marshal(response)
	if err != nil || len(encoded) > outputLimit {
		return g.finish(id, "dispatching", "output_blocked")
	}
	if response.IsError {
		return g.finish(id, "dispatching", "tool_error")
	}
	if ok, err := change(g.db, id, "dispatching", "succeeded", false); err != nil || !ok {
		return toolError("Outcome could not be recorded. Inspect audit before retrying.")
	}
	return response
}

func (g *gateway) finish(id int64, from, to string) *mcp.CallToolResult {
	if ok, err := change(g.db, id, from, to, false); err != nil || !ok {
		return toolError("Outcome could not be recorded. Inspect audit before retrying.")
	}
	return toolError(fmt.Sprintf("Gateway decision: %s (request %d)", to, id))
}

func (g *gateway) wait(ctx context.Context, id int64, deadline time.Time) (string, error) {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		var state string
		if err := g.db.QueryRow("SELECT state FROM calls WHERE id=?", id).Scan(&state); err != nil {
			return "", err
		}
		outcome := ""
		if ctx.Err() != nil {
			outcome = "cancelled"
		} else if !time.Now().Before(deadline) {
			outcome = "expired"
		}
		if outcome != "" && (state == "pending" || state == "approved") {
			changed, err := change(g.db, id, state, outcome, false)
			if err != nil {
				return "", err
			}
			if changed {
				return outcome, nil
			}
			continue
		}
		if state != "pending" {
			return state, nil
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
}

func serve(ctx context.Context, db *sql.DB, dir, path string) error {
	lock, err := os.OpenFile(filepath.Join(dir, "serve.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("another gateway is serving this state directory")
	}
	if _, err = db.Exec(`UPDATE calls SET state=CASE WHEN state='dispatching' THEN 'indeterminate' ELSE 'expired' END,summary='{}'
 WHERE state IN ('dispatching','pending','approved','allowed')`); err != nil {
		return err
	}
	p, revision, err := loadPolicy(path)
	if err != nil {
		return err
	}
	command := exec.CommandContext(ctx, p.Command, p.Args...)
	command.Dir = p.Directory
	command.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8"}
	for _, name := range p.EnvFromHost {
		if value, present := os.LookupEnv(name); present {
			command.Env = slices.DeleteFunc(command.Env, func(entry string) bool {
				return strings.HasPrefix(entry, name+"=")
			})
			command.Env = append(command.Env, name+"="+value)
		}
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "mcp-security-gateway", Version: "0.1.0"}, nil)
	setupCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	upstream, err := client.Connect(setupCtx, &mcp.CommandTransport{Command: command}, nil)
	if err != nil {
		return errors.New("could not connect to configured MCP server")
	}
	defer upstream.Close()
	g := gateway{db: db, upstream: upstream, policy: p, revision: revision, session: fmt.Sprintf("%x", time.Now().UnixNano()), policyPath: path, tools: map[string]*mcp.Tool{}}
	catalog, err := g.catalog(setupCtx)
	if err != nil {
		return errors.New("could not read upstream tool catalog")
	}
	server := mcp.NewServer(&mcp.Implementation{Name: "mcp-security-gateway", Version: "0.1.0"}, nil)
	for name, tool := range catalog {
		action := p.Tools[name].Action
		if action == "allow" || action == "approve" {
			schema, ok := tool.InputSchema.(map[string]any)
			if !ok || schema["type"] != "object" {
				continue
			}
			digest := fmt.Sprintf("%x", fingerprint(tool))
			if _, err := db.Exec("INSERT OR IGNORE INTO tool_pins(server,tool,digest) VALUES(?,?,?)", p.Server, name, digest); err != nil {
				return err
			}
			var pinned string
			if err := db.QueryRow("SELECT digest FROM tool_pins WHERE server=? AND tool=?", p.Server, name).Scan(&pinned); err != nil {
				return err
			}
			if pinned != digest {
				fmt.Fprintln(os.Stderr, "Tool definition changed:", name)
				continue
			}
			g.tools[name] = tool
			server.AddTool(&mcp.Tool{Name: name, Description: tool.Description, InputSchema: tool.InputSchema}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return g.call(ctx, req), nil
			})
		}
	}
	server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method == "tools/call" {
				return g.call(ctx, req.(*mcp.CallToolRequest)), nil
			}
			return next(ctx, method, req)
		}
	})
	return server.Run(ctx, &mcp.StdioTransport{})
}

func demo(ctx context.Context) error {
	server := mcp.NewServer(&mcp.Implementation{Name: "demo-library", Version: "0.1.0"}, nil)
	type input struct {
		Topic string `json:"topic"`
	}
	for name, description := range map[string]string{"lookup": "Look up a fictional library topic", "read_private": "Read a fictional restricted library note", "read_hidden": "Read a blocked fictional note"} {
		mcp.AddTool(server, &mcp.Tool{Name: name, Description: description}, func(_ context.Context, _ *mcp.CallToolRequest, args input) (*mcp.CallToolResult, any, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "Fictional library result for " + args.Topic}}}, nil, nil
		})
	}
	return server.Run(ctx, &mcp.StdioTransport{})
}

func printRows(db *sql.DB, query string) error {
	rows, err := db.Query(query)
	if err != nil {
		return err
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(os.Stdout)
	for rows.Next() {
		values := make([]any, len(columns))
		targets := make([]any, len(columns))
		for index := range targets {
			targets[index] = &values[index]
		}
		if err = rows.Scan(targets...); err != nil {
			return err
		}
		entry := map[string]any{}
		for index, name := range columns {
			entry[name] = values[index]
		}
		if err = encoder.Encode(entry); err != nil {
			return err
		}
	}
	return rows.Err()
}

func run(ctx context.Context, args []string) error {
	if len(args) > 0 && args[0] == "config" {
		if len(args) != 4 || args[2] == "" || args[3] == "" {
			return errors.New(clientConfigUsage)
		}
		executable, err := os.Executable()
		if err != nil {
			return err
		}
		return writeClientConfig(os.Stdout, args[1], executable, args[2], args[3])
	}
	if len(args) == 1 && args[0] == "demo" {
		return demo(ctx)
	}
	if len(args) < 2 {
		return errors.New("usage: gateway demo | config CLIENT STATE POLICY | serve STATE POLICY | pending STATE | approve STATE ID | deny STATE ID | audit STATE")
	}
	dir, err := filepath.Abs(args[1])
	if err != nil {
		return err
	}
	db, err := openStore(dir)
	if err != nil {
		return err
	}
	defer db.Close()
	switch args[0] {
	case "serve":
		if len(args) != 3 {
			return errors.New("usage: gateway serve STATE POLICY")
		}
		return serve(ctx, db, dir, args[2])
	case "pending":
		if len(args) != 2 {
			return errors.New("usage: gateway pending STATE")
		}
		return printRows(db, `SELECT id,server,tool,summary,deadline AS deadline_unix_ms FROM calls
  WHERE state='pending' AND deadline>unixepoch('now','subsec')*1000 ORDER BY id`)
	case "audit":
		if len(args) != 2 {
			return errors.New("usage: gateway audit STATE")
		}
		return printRows(db, `SELECT a.seq,a.at,a.call_id,c.session,c.server,c.tool,c.rule,c.policy,a.state
  FROM audit a JOIN calls c ON c.id=a.call_id ORDER BY a.seq`)
	case "review":
		if len(args) != 4 {
			return errors.New("usage: gateway review STATE SERVER TOOL")
		}
		lock, err := os.OpenFile(filepath.Join(dir, "serve.lock"), os.O_CREATE|os.O_RDWR, 0600)
		if err != nil {
			return err
		}
		defer lock.Close()
		if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			return errors.New("stop the gateway before recording a tool review")
		}
		_, err = db.Exec("DELETE FROM tool_pins WHERE server=? AND tool=?", args[2], args[3])
		return err
	case "approve", "deny":
		if len(args) != 3 {
			return errors.New("usage: gateway approve|deny STATE ID")
		}
		var id int64
		if err = json.Unmarshal([]byte(args[2]), &id); err != nil || id <= 0 {
			return errors.New("invalid request ID")
		}
		state := "approved"
		if args[0] == "deny" {
			state = "denied"
		}
		changed, err := change(db, id, "pending", state, true)
		if err != nil {
			return err
		}
		if !changed {
			return errors.New("request is no longer pending or has expired")
		}
		fmt.Println(state)
		return nil
	default:
		return errors.New("unknown command")
	}
}

func main() {
	syscall.Umask(0077)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
