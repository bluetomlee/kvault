package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	configFile    = "config.json"
	masterKeyFile = "master.key"
	masterKeyEnv  = "KVAULT_MASTER_KEY"
	keyCommandEnv = "KVAULT_KEY_COMMAND"
)

// Config records where the master key lives. It holds no secret itself.
//
//	file      master.key next to the store (weakest: same disk as the data)
//	keychain  macOS login keychain
//	command   output of $KVAULT_KEY_COMMAND, e.g. a cloud KMS decrypt call
//	env       $KVAULT_MASTER_KEY only
//
// The command itself is deliberately NOT stored here: this file is not
// authenticated, and a command read from it would let anyone who can write
// the data directory run code as the kvault user.
type Config struct {
	KeySource string `json:"key_source"`
}

func keyCommand() ([]byte, error) {
	cmd := os.Getenv(keyCommandEnv)
	if cmd == "" {
		return nil, fmt.Errorf("the master key comes from a command, but %s is not set", keyCommandEnv)
	}
	out, err := sysCommand("sh", "-c", cmd).Output()
	if err != nil {
		return nil, fmt.Errorf("key command failed: %w", err)
	}
	return out, nil
}

const keySourceEnv = "KVAULT_KEY_SOURCE"

// loadConfig says where the master key comes from. config.json is only a
// convenience: it is not authenticated, so anyone who can write the data
// directory could point it at a key of their own. The environment wins:
// $KVAULT_KEY_SOURCE pins the source, and setting $KVAULT_KEY_COMMAND means
// "command" whatever the file says. A deployment that keeps its key outside
// the data directory should set one of them.
func loadConfig(dir string) Config {
	c := Config{KeySource: "file"}
	if b, err := os.ReadFile(filepath.Join(dir, configFile)); err == nil {
		json.Unmarshal(b, &c)
	}
	if v := os.Getenv(keySourceEnv); v != "" {
		c.KeySource = v
	} else if os.Getenv(keyCommandEnv) != "" {
		c.KeySource = "command"
	}
	return c
}

// sysBin finds a system program by looking only in the system's own
// directories. Looking along $PATH would let anything that can put a file
// in a directory on it stand in for `stty` while the operator types a
// secret, or for `sh` while the key command runs.
func sysBin(name string) (string, error) {
	for _, dir := range []string{"/bin", "/usr/bin", "/sbin", "/usr/sbin"} {
		p := filepath.Join(dir, name)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s not found in the system directories", name)
}

// sysCommand is exec.Command for a system program, with the master key
// kept out of its environment.
func sysCommand(name string, args ...string) *exec.Cmd {
	p, err := sysBin(name)
	if err != nil {
		p = "/nonexistent/" + name // Run will fail with a clear path
	}
	cmd := exec.Command(p, args...)
	cmd.Env = childEnv()
	return cmd
}

// private reports an error if a file holding key material can be read or
// written by anyone but its owner.
func private(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symbolic link; kvault will not follow it", path)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s is accessible to other users (mode %o); run: chmod 600 %s", path, fi.Mode().Perm(), path)
	}
	return nil
}

// childEnv is the environment for programs kvault starts: its own, minus
// anything that is or yields the master key.
func childEnv() []string {
	var out []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, masterKeyEnv+"=") && !strings.HasPrefix(kv, keyCommandEnv+"=") {
			out = append(out, kv)
		}
	}
	return out
}

// writeNew creates a file that must not exist yet and never follows a
// symbolic link: kvault writes into directories other programs may be able
// to prepare.
func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, mode)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	return werr
}

func saveConfig(dir string, c Config) error {
	b, _ := json.MarshalIndent(c, "", "  ")
	return os.WriteFile(filepath.Join(dir, configFile), append(b, '\n'), 0o600)
}

func decodeKey(s string) ([]byte, error) {
	k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(k) != 32 {
		return nil, errors.New("master key must be 32 bytes, base64-encoded")
	}
	return k, nil
}

// masterKey fetches the key from the configured source. $KVAULT_MASTER_KEY
// always wins when set.
func masterKey(dir string) ([]byte, error) {
	if v := os.Getenv(masterKeyEnv); v != "" {
		return decodeKey(v)
	}
	c := loadConfig(dir)
	switch c.KeySource {
	case "file":
		if err := private(filepath.Join(dir, masterKeyFile)); err != nil {
			if os.IsNotExist(err) {
				return nil, fmt.Errorf("master key not found, run `kvault init`: %w", err)
			}
			return nil, err
		}
		b, err := os.ReadFile(filepath.Join(dir, masterKeyFile))
		if err != nil {
			return nil, err
		}
		return decodeKey(string(b))
	case "keychain":
		out, err := sysCommand("security", "find-generic-password", "-a", "master", "-s", keychainService(dir), "-w").Output()
		if err != nil {
			return nil, fmt.Errorf("master key not found in the keychain: %w", err)
		}
		return decodeKey(string(out))
	case "command":
		out, err := keyCommand()
		if err != nil {
			return nil, err
		}
		return decodeKey(string(out))
	case "env":
		return nil, fmt.Errorf("%s is not set", masterKeyEnv)
	}
	return nil, fmt.Errorf("unknown key source %q", c.KeySource)
}

// createMasterKey generates a key and stores it at the configured source.
// For "command" and "env" the key is managed outside kvault and only checked.
func createMasterKey(dir string, c Config) error {
	switch c.KeySource {
	case "env":
		if os.Getenv(masterKeyEnv) == "" {
			return fmt.Errorf("%s is not set", masterKeyEnv)
		}
		return nil
	case "command":
		out, err := keyCommand()
		if err != nil {
			return err
		}
		_, err = decodeKey(string(out))
		return err
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return err
	}
	enc := base64.StdEncoding.EncodeToString(k)
	switch c.KeySource {
	case "file":
		return writeNew(filepath.Join(dir, masterKeyFile), []byte(enc+"\n"), 0o600)
	case "keychain":
		// Fed through `security -i` on stdin so the key never appears in
		// the process list.
		cmd := sysCommand("security", "-i")
		cmd.Stdin = strings.NewReader(fmt.Sprintf("add-generic-password -U -a master -s %s -w %s\n", keychainService(dir), enc))
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("keychain write failed: %v: %s", err, out)
		}
		if _, err := sysCommand("security", "find-generic-password", "-a", "master", "-s", keychainService(dir)).Output(); err != nil {
			return errors.New("keychain write did not take effect")
		}
		return nil
	}
	return fmt.Errorf("unknown key source %q", c.KeySource)
}

// keychainService names the keychain item for one data directory.
func keychainService(dir string) string {
	abs, err := filepath.Abs(dir)
	if err != nil {
		abs = dir
	}
	sum := sha256.Sum256([]byte(abs))
	return "kvault-" + hex.EncodeToString(sum[:8])
}

func keychainDelete(dir string) error {
	return sysCommand("security", "delete-generic-password", "-a", "master", "-s", keychainService(dir)).Run()
}
