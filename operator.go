package main

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
)

type operatorRequest struct {
	Action string   `json:"action"`
	Args   []string `json:"args,omitempty"`
}

type operatorResponse struct {
	OK    bool             `json:"ok"`
	Error string           `json:"error,omitempty"`
	State string           `json:"state,omitempty"`
	Rows  []map[string]any `json:"rows,omitempty"`
}

func queryRows(db *sql.DB, query string) ([]map[string]any, error) {
	rows, err := db.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	result := []map[string]any{}
	for rows.Next() {
		values := make([]any, len(columns))
		targets := make([]any, len(columns))
		for i := range targets {
			targets[i] = &values[i]
		}
		if err := rows.Scan(targets...); err != nil {
			return nil, err
		}
		entry := map[string]any{}
		for i, name := range columns {
			if data, ok := values[i].([]byte); ok {
				values[i] = string(data)
			}
			entry[name] = values[i]
		}
		result = append(result, entry)
	}
	return result, rows.Err()
}

func decide(db *sql.DB, action, rawID string) (string, error) {
	id, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil || id <= 0 {
		return "", errors.New("invalid request ID")
	}
	state := "approved"
	if action == "deny" {
		state = "denied"
	}
	changed, err := change(db, id, "pending", state, true)
	if err != nil {
		return "", err
	}
	if !changed {
		return "", errors.New("request is no longer pending or has expired")
	}
	return state, nil
}

func handleOperator(db *sql.DB, request operatorRequest) operatorResponse {
	response := operatorResponse{OK: true}
	var err error
	switch request.Action {
	case "pending":
		if len(request.Args) != 0 {
			err = errors.New("pending takes no arguments")
			break
		}
		response.Rows, err = queryRows(db, `SELECT id,server,tool,summary,deadline AS deadline_unix_ms FROM calls
 WHERE state='pending' AND deadline>unixepoch('now','subsec')*1000 ORDER BY id`)
	case "audit":
		if len(request.Args) != 0 {
			err = errors.New("audit takes no arguments")
			break
		}
		response.Rows, err = queryRows(db, `SELECT a.seq,a.at,a.call_id,c.session,c.server,c.tool,c.rule,c.policy,a.state
 FROM audit a JOIN calls c ON c.id=a.call_id ORDER BY a.seq`)
	case "pins":
		if len(request.Args) != 0 {
			err = errors.New("pins takes no arguments")
			break
		}
		response.Rows, err = queryRows(db, pinsQuery)
	case "approve", "deny":
		if len(request.Args) != 1 {
			err = errors.New("approve and deny require one request ID")
			break
		}
		response.State, err = decide(db, request.Action, request.Args[0])
	case "confirm-tool":
		if len(request.Args) != 3 {
			err = errors.New("confirm-tool requires SERVER TOOL EXACT_DIGEST")
			break
		}
		err = confirmTool(db, request.Args[0], request.Args[1], request.Args[2])
		if err == nil {
			response.State = "confirmed; restart the gateway to expose the tool"
		}
	default:
		err = errors.New("operator channel permits only pending, audit, pins, approve, deny, and confirm-tool")
	}
	if err != nil {
		response.OK = false
		response.Error = err.Error()
	}
	return response
}

func serveOperatorConnection(db *sql.DB, conn net.Conn) {
	defer conn.Close()
	decoder := json.NewDecoder(io.LimitReader(conn, 64*1024))
	decoder.DisallowUnknownFields()
	var request operatorRequest
	if err := decoder.Decode(&request); err != nil {
		json.NewEncoder(conn).Encode(operatorResponse{Error: "invalid operator request"})
		return
	}
	json.NewEncoder(conn).Encode(handleOperator(db, request))
}

func operatorCommand(ctx context.Context, socket string, request operatorRequest, out io.Writer) error {
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "unix", socket)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := json.NewEncoder(conn).Encode(request); err != nil {
		return err
	}
	if unix, ok := conn.(*net.UnixConn); ok {
		unix.CloseWrite()
	}
	var response operatorResponse
	if err := json.NewDecoder(bufio.NewReader(conn)).Decode(&response); err != nil {
		return err
	}
	if !response.OK {
		return errors.New(response.Error)
	}
	encoder := json.NewEncoder(out)
	for _, row := range response.Rows {
		if err := encoder.Encode(row); err != nil {
			return err
		}
	}
	if response.State != "" {
		_, err = fmt.Fprintln(out, response.State)
	}
	return err
}

func printRows(db *sql.DB, query string) error {
	rows, err := queryRows(db, query)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(os.Stdout)
	for _, row := range rows {
		if err := encoder.Encode(row); err != nil {
			return err
		}
	}
	return nil
}
