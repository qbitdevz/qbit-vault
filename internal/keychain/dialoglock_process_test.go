package keychain

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/secret"
)

// S3 with separate processes: the test binary re-runs itself as the callers
// (TestMain, envUnlockChild), each with its own dialog counter line in a shared
// file.

const (
	envUnlockChild = "QBIT_VAULT_TEST_UNLOCK_CHILD" // "answer" or "cancel"
	envChildHome   = "QBIT_VAULT_TEST_CHILD_HOME"
	envChildRun    = "QBIT_VAULT_TEST_CHILD_RUN"
	envChildLog    = "QBIT_VAULT_TEST_CHILD_LOG"
)

func keyDigest(k secret.Secret) string {
	b := k.Reveal()
	defer clear(b)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// unlockChildMain is one caller process: it unlocks, appends one line to the
// log for every dialog it opens and prints what it got, never a key.
func unlockChildMain() {
	memoryBacked = func(string) bool { return true }
	argonParams = kdfParams{Alg: algArgon2id, T: 1, MKiB: 1024, P: 1}
	minMKiB = 1024
	home, run, logPath := os.Getenv(envChildHome), os.Getenv(envChildRun), os.Getenv(envChildLog)
	cancelling := os.Getenv(envUnlockChild) == "cancel"
	opts := cacheOpts(run)
	opts.DialogWait = 30 * time.Second
	opts.Passphrase = func(bool) (secret.Secret, error) {
		f, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			os.Exit(4)
		}
		_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
		_ = f.Close()
		time.Sleep(1500 * time.Millisecond) // the dialog is open
		if cancelling {
			MarkUnlockCancelled(home, testID, time.Now(), opts)
			return secret.Secret{}, errors.New("cancelled")
		}
		return secret.New("passphrase", []byte(fixturePass)), nil
	}
	k, _, err := Unlock(home, testID, opts)
	switch {
	case err == nil:
		fmt.Println("KEY", keyDigest(k))
		os.Exit(0)
	case errors.Is(err, ErrUnlockDeclined):
		fmt.Println("DECLINED")
	default:
		fmt.Println("CANCELLED")
	}
	os.Exit(1)
}

// runChildren starts n caller processes at once and returns what each printed.
func runChildren(t *testing.T, mode, home, run, logPath string, n int) []string {
	t.Helper()
	outs := make([]string, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cmd := exec.Command(os.Args[0])
			cmd.Env = append(os.Environ(), envUnlockChild+"="+mode, envChildHome+"="+home, envChildRun+"="+run, envChildLog+"="+logPath)
			b, _ := cmd.Output() // a non-zero exit is the outcome under test
			outs[i] = strings.TrimSpace(string(b))
		}()
	}
	wg.Wait()
	return outs
}

func dialogLines(t *testing.T, logPath string) int {
	t.Helper()
	b, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Count(string(b), "\n")
}

func TestUnlockDialogOnceAcrossProcesses(t *testing.T) {
	home, run, master := lockedVault(t)
	logPath := t.TempDir() + "/dialogs"
	outs := runChildren(t, "answer", home, run, logPath, 5)
	for i, o := range outs {
		if o != "KEY "+keyDigest(master) {
			t.Errorf("process %d printed %q, want the master key's digest", i, o)
		}
	}
	if n := dialogLines(t, logPath); n != 1 {
		t.Fatalf("%d dialogs opened by 5 processes, want 1", n)
	}
}

func TestUnlockCancelAcrossProcesses(t *testing.T) {
	home, run, _ := lockedVault(t)
	logPath := t.TempDir() + "/dialogs"
	outs := runChildren(t, "cancel", home, run, logPath, 5)
	var cancelled, declined int
	for _, o := range outs {
		switch o {
		case "CANCELLED":
			cancelled++
		case "DECLINED":
			declined++
		default:
			t.Errorf("a process printed %q", o)
		}
	}
	if n := dialogLines(t, logPath); n != 1 || cancelled != 1 || declined != 4 {
		t.Fatalf("dialogs=%d cancelled=%d declined=%d, want 1, 1 and 4", n, cancelled, declined)
	}
}

// A holder that dies with the dialog open leaves nobody blocked: the next
// caller takes the gate and asks.
func TestUnlockHolderKilledDoesNotBlock(t *testing.T) {
	home, run, master := lockedVault(t)
	logPath := t.TempDir() + "/dialogs"
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), envUnlockChild+"=answer", envChildHome+"="+home, envChildRun+"="+run, envChildLog+"="+logPath)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(logPath); err == nil && len(b) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = cmd.Process.Kill() // the dialog's process dies with the gate held
	_ = cmd.Wait()
	var asked int
	opts := cacheOpts(run)
	opts.DialogWait = 5 * time.Second
	opts.Passphrase = countingPass(fixturePass, &asked, nil)
	start := time.Now()
	got, _, err := Unlock(home, testID, opts)
	if err != nil || asked != 1 || keyDigest(got) != keyDigest(master) {
		t.Fatalf("err=%v asked=%d", err, asked)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("a dead holder blocked the caller for %v", time.Since(start))
	}
}
