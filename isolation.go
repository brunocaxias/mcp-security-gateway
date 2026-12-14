package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"syscall"
)

type isolationConfig struct {
	ServiceUID      int    `json:"service_uid"`
	OperatorUID     int    `json:"operator_uid"`
	AgentGID        int    `json:"agent_gid"`
	OperatorGID     int    `json:"operator_gid"`
	TransportSocket string `json:"transport_socket"`
	OperatorSocket  string `json:"operator_socket"`
}

func validateIsolationConfig(mode string, cfg isolationConfig) error {
	if mode == "pilot" {
		if cfg != (isolationConfig{}) {
			return errors.New("pilot mode must not define isolation")
		}
		return nil
	}
	if mode != "hardened" {
		return errors.New("mode must be pilot or hardened")
	}
	if cfg.ServiceUID <= 0 || cfg.OperatorUID <= 0 || cfg.ServiceUID == cfg.OperatorUID {
		return errors.New("hardened mode requires distinct, non-root service_uid and operator_uid")
	}
	if cfg.AgentGID <= 0 || cfg.OperatorGID <= 0 || cfg.AgentGID == cfg.OperatorGID {
		return errors.New("hardened mode requires distinct, non-root agent_gid and operator_gid")
	}
	if !filepath.IsAbs(cfg.TransportSocket) || !filepath.IsAbs(cfg.OperatorSocket) || cfg.TransportSocket == cfg.OperatorSocket {
		return errors.New("hardened mode requires distinct absolute transport_socket and operator_socket paths")
	}
	return nil
}

func statIDs(info os.FileInfo) (uid, gid int, ok bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(stat.Uid), int(stat.Gid), true
}

func validateSocketDirectory(socket string, serviceUID, groupID int) error {
	dir := filepath.Dir(socket)
	if err := validateSocketDirectoryEntry(dir, serviceUID, groupID); err != nil {
		return err
	}
	if err := validateTrustedParents(filepath.Dir(dir), 0, serviceUID); err != nil {
		return fmt.Errorf("socket parent is not trusted: %w", err)
	}
	return nil
}

func validateSocketDirectoryEntry(dir string, serviceUID, groupID int) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("socket directory %s: %w", dir, err)
	}
	uid, gid, ok := statIDs(info)
	if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || uid != serviceUID || gid != groupID || info.Mode().Perm() != 0710 || info.Mode()&os.ModeSetgid == 0 {
		return fmt.Errorf("socket directory %s must be service-owned, group %d, mode 2710, and not a symlink", dir, groupID)
	}
	return nil
}

func validateTrustedFile(path string, owners ...int) error {
	if !filepath.IsAbs(path) {
		return errors.New("trusted file path must be absolute")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	uid, _, ok := statIDs(info)
	if !ok || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || !slices.Contains(owners, uid) || info.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("trusted file %s must be regular, owned by an authorized operator or root, and not group/world writable", path)
	}
	return validateTrustedParents(filepath.Dir(path), owners...)
}

func validateTrustedParents(dir string, owners ...int) error {
	for {
		info, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		uid, _, ok := statIDs(info)
		if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || !slices.Contains(owners, uid) || info.Mode().Perm()&0022 != 0 {
			return fmt.Errorf("trusted path directory %s must be owned by an authorized identity and not group/world writable", dir)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil
		}
		dir = parent
	}
}

func validateHardenedRuntime(p policy, policyPath, stateDir string) error {
	cfg := p.Isolation
	if os.Geteuid() != cfg.ServiceUID {
		return fmt.Errorf("hardened daemon must run as configured service_uid %d", cfg.ServiceUID)
	}
	groups, err := os.Getgroups()
	if err != nil {
		return err
	}
	groups = append(groups, os.Getegid())
	if !slices.Contains(groups, cfg.AgentGID) || !slices.Contains(groups, cfg.OperatorGID) {
		return errors.New("gateway service account must be a member of both configured socket groups")
	}
	if err := validateTrustedFile(policyPath, 0, cfg.OperatorUID); err != nil {
		return fmt.Errorf("policy is not trusted: %w", err)
	}
	if err := validateTrustedFile(p.Command, 0, cfg.OperatorUID); err != nil {
		return fmt.Errorf("upstream command is not trusted: %w", err)
	}
	if p.Directory != "" {
		if err := validateTrustedParents(p.Directory, 0, cfg.OperatorUID); err != nil {
			return fmt.Errorf("upstream working directory is not trusted: %w", err)
		}
	}
	stateInfo, err := os.Lstat(stateDir)
	if err != nil {
		return fmt.Errorf("hardened state directory must be provisioned before startup: %w", err)
	}
	stateUID, _, ok := statIDs(stateInfo)
	if !ok || !stateInfo.IsDir() || stateInfo.Mode()&os.ModeSymlink != 0 || stateUID != cfg.ServiceUID || stateInfo.Mode().Perm() != 0700 {
		return errors.New("hardened state directory must be service-owned, mode 0700, and not a symlink")
	}
	if err := validateTrustedParents(filepath.Dir(stateDir), 0, cfg.ServiceUID); err != nil {
		return fmt.Errorf("state parent is not trusted: %w", err)
	}
	if err := validateSocketDirectory(cfg.TransportSocket, cfg.ServiceUID, cfg.AgentGID); err != nil {
		return err
	}
	return validateSocketDirectory(cfg.OperatorSocket, cfg.ServiceUID, cfg.OperatorGID)
}

func listenIsolated(path string, uid, gid int) (*net.UnixListener, error) {
	if info, err := os.Lstat(path); err == nil {
		owner, group, ok := statIDs(info)
		if !ok || info.Mode()&os.ModeSocket == 0 || owner != uid || group != gid {
			return nil, fmt.Errorf("refusing to replace unexpected socket path %s", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0660); err != nil {
		listener.Close()
		os.Remove(path)
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		listener.Close()
		os.Remove(path)
		return nil, err
	}
	owner, group, ok := statIDs(info)
	if !ok || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0660 || owner != uid || group != gid {
		listener.Close()
		os.Remove(path)
		return nil, errors.New("created socket does not have the required owner, group, and mode 0660")
	}
	return listener, nil
}

func proxyStdio(ctxDone <-chan struct{}, socket string, in io.Reader, out io.Writer) error {
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		return err
	}
	defer conn.Close()
	errs := make(chan error, 2)
	go func() {
		_, copyErr := io.Copy(conn, in)
		if closeErr := conn.CloseWrite(); copyErr == nil {
			copyErr = closeErr
		}
		errs <- copyErr
	}()
	go func() {
		_, copyErr := io.Copy(out, conn)
		errs <- copyErr
	}()
	for range 2 {
		select {
		case err = <-errs:
			if err != nil {
				return err
			}
		case <-ctxDone:
			return errors.New("connection cancelled")
		}
	}
	return nil
}
