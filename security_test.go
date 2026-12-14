package main

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func secureTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestPinsRequireExactConfirmationAndMigrateAutoPins(t *testing.T) {
	dir := secureTempDir(t)
	legacy, err := sql.Open("sqlite", filepath.Join(dir, "gateway.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	legacyDigest := strings.Repeat("a", 64)
	if _, err := legacy.Exec(`CREATE TABLE tool_pins (server TEXT NOT NULL,tool TEXT NOT NULL,digest TEXT NOT NULL,PRIMARY KEY(server,tool));
 INSERT INTO tool_pins(server,tool,digest) VALUES('server','tool',?)`, legacyDigest); err != nil {
		t.Fatal(err)
	}
	legacy.Close()
	db, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var confirmed int
	if err := db.QueryRow("SELECT confirmed FROM tool_pins WHERE server='server' AND tool='tool'").Scan(&confirmed); err != nil || confirmed != 0 {
		t.Fatalf("legacy pin must migrate unconfirmed: %d %v", confirmed, err)
	}
	observed := strings.Repeat("b", 64)
	if active, err := observeTool(db, "server", "tool", observed); err != nil || active {
		t.Fatalf("unconfirmed observation became active: %v %v", active, err)
	}
	if err := confirmTool(db, "server", "tool", legacyDigest); err == nil || !strings.Contains(err.Error(), observed) {
		t.Fatalf("wrong digest was not rejected with observed digest: %v", err)
	}
	if err := confirmTool(db, "server", "tool", observed); err != nil {
		t.Fatal(err)
	}
	if active, err := observeTool(db, "server", "tool", observed); err != nil || !active {
		t.Fatalf("exact confirmation did not activate: %v %v", active, err)
	}
	changed := strings.Repeat("c", 64)
	if active, err := observeTool(db, "server", "tool", changed); err != nil || active {
		t.Fatalf("changed definition remained active: %v %v", active, err)
	}
}

func TestOutputFilter(t *testing.T) {
	result, ok := filterOutput(&mcp.CallToolResult{
		Meta:    mcp.Meta{"secret": "drop"},
		Content: []mcp.Content{&mcp.TextContent{Text: "safe", Meta: mcp.Meta{"nested": "drop"}}},
	})
	if !ok || len(result.Meta) != 0 || result.Content[0].(*mcp.TextContent).Meta != nil {
		t.Fatalf("text output was not sanitized: %#v", result)
	}
	structured, ok := filterOutput(&mcp.CallToolResult{StructuredContent: map[string]any{"count": 1}})
	if !ok || structured.StructuredContent == nil {
		t.Fatal("ordinary structured output must remain supported")
	}
	if _, ok := filterOutput(&mcp.CallToolResult{StructuredContent: map[string]any{"value": strings.Repeat("x", outputLimit)}}); ok {
		t.Fatal("oversized structured output must be blocked")
	}
	if _, ok := filterOutput(&mcp.CallToolResult{Content: []mcp.Content{&mcp.ResourceLink{URI: "file:///private", Name: "private"}}}); ok {
		t.Fatal("resource links must be blocked")
	}
	if _, ok := filterOutput(&mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: strings.Repeat("x", outputLimit)}}}); ok {
		t.Fatal("oversized output must be blocked")
	}
}

func TestStatePermissionsAndLocking(t *testing.T) {
	insecure := t.TempDir()
	if err := os.Chmod(insecure, 0755); err != nil {
		t.Fatal(err)
	}
	if db, err := openStore(insecure); err == nil {
		db.Close()
		t.Fatal("insecure state directory was accepted")
	}
	dir := secureTempDir(t)
	db, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	info, err := os.Stat(filepath.Join(dir, "gateway.sqlite"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("database permissions: %v %v", info, err)
	}
	first, err := acquireStateLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if second, err := acquireStateLock(dir); err == nil {
		second.Close()
		t.Fatal("second serving lock was accepted")
	}
}

func TestIsolationPermissionsAndOperatorBoundary(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0710|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	uid, gid, ok := statIDs(info)
	if !ok {
		t.Fatal("missing unix ownership")
	}
	if err := validateSocketDirectoryEntry(dir, uid, gid); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0770|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	if err := validateSocketDirectoryEntry(dir, uid, gid); err == nil {
		t.Fatal("group-writable socket directory was accepted")
	}
	if err := os.Chmod(dir, 0710|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "gateway.sock")
	listener, err := listenIsolated(socket, uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	socketInfo, err := os.Lstat(socket)
	listener.Close()
	os.Remove(socket)
	if err != nil || socketInfo.Mode().Perm() != 0660 {
		t.Fatalf("isolated socket permissions: %v %v", socketInfo, err)
	}
	if err := validateIsolationConfig("hardened", isolationConfig{ServiceUID: 1, OperatorUID: 1, AgentGID: 2, OperatorGID: 3, TransportSocket: "/a", OperatorSocket: "/b"}); err == nil {
		t.Fatal("shared service/operator identity was accepted")
	}
	state := secureTempDir(t)
	db, err := openStore(state)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if response := handleOperator(db, operatorRequest{Action: "call", Args: []string{"tool"}}); response.OK || !strings.Contains(response.Error, "permits only") {
		t.Fatalf("operator channel accepted agent operation: %+v", response)
	}
	result, err := db.Exec("INSERT INTO calls(session,server,tool,rule,policy,state,summary,deadline) VALUES('s','server','tool','approve','p','pending','{}',?)", time.Now().Add(time.Minute).UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	response := handleOperator(db, operatorRequest{Action: "approve", Args: []string{fmt.Sprint(id)}})
	if !response.OK || response.State != "approved" {
		t.Fatalf("operator approval failed: %+v", response)
	}
}

func TestStdioProxy(t *testing.T) {
	dir := t.TempDir()
	socket := filepath.Join(dir, "transport.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverDone := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer conn.Close()
		request, err := io.ReadAll(conn)
		if err == nil && string(request) != "harmless\n" {
			err = &unexpectedValue{string(request)}
		}
		if err == nil {
			_, err = conn.Write([]byte("accepted\n"))
		}
		serverDone <- err
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var out strings.Builder
	if err := proxyStdio(ctx.Done(), socket, strings.NewReader("harmless\n"), &out); err != nil {
		t.Fatal(err)
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
	if out.String() != "accepted\n" {
		t.Fatalf("unexpected proxy response %q", out.String())
	}
}

type unexpectedValue struct{ value string }

func (e *unexpectedValue) Error() string { return "unexpected value: " + e.value }
