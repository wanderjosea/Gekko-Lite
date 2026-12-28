package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestBrowserValidationAndArgv(t *testing.T) {
	for _, good := range []string{"https://portal.example/a", "http://10.0.0.1/"} {
		if err := validateBrowserURL(good); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range []string{"file:///etc/passwd", "javascript:alert(1)", "--incognito", "https:///sin-host"} {
		if validateBrowserURL(bad) == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
	args := browserArgv("/usr/bin/brave-browser", "/p", "/d", 41080, "https://portal.example/")
	if args[len(args)-2] != "--" || args[len(args)-1] != "https://portal.example/" {
		t.Fatal(args)
	}
}

func TestBrowserSignalMovesDownloadsAndRemovesProfile(t *testing.T) {
	if os.Getenv("GEKKO_BROWSER_SIGNAL_CHILD") == "1" {
		runtime := os.Getenv("GEKKO_BROWSER_RUNTIME")
		browser := filepath.Join(runtime, "brave-browser")
		script := "#!/bin/sh\nprofile=\nfor arg do case \"$arg\" in --user-data-dir=*) profile=${arg#*=};; esac; done\ndownloads=$(sed -n 's/.*\"default_directory\":\"\\([^\"]*\\)\".*/\\1/p' \"$profile/Default/Preferences\")\n(trap '' HUP; exec sleep 300) &\necho $! > \"${0%/*}/hijo.pid\"\nprintf proof > \"$downloads/proof.txt\"\ntrap 'exit 0' TERM\nwhile :; do sleep 1; done\n"
		if err := os.WriteFile(browser, []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
		_ = os.Setenv("XDG_RUNTIME_DIR", runtime)
		_ = os.Setenv("GEKKO_OP_BROWSER", browser)
		startBrowserDaemon = func(_, sockDir, _, _ string) (*daemonProcess, error) {
			dirfd, err := openSockDir(sockDir, os.Getuid())
			if err != nil {
				return nil, err
			}
			done := make(chan struct{})
			close(done)
			reader, writer, err := os.Pipe()
			if err != nil {
				syscall.Close(dirfd)
				return nil, err
			}
			_ = reader.Close()
			return &daemonProcess{stdin: writer, done: done, sockName: "fake.sock", dirfd: dirfd, stderr: &lockedBuffer{}}, nil
		}
		if err := runBrowser(browserOptions{policy: testPolicyToken(), opID: strings.Repeat("a", 64), sockDir: os.Getenv("GEKKO_BROWSER_SOCKS"), workspace: os.Getenv("GEKKO_BROWSER_WS"), rawURL: "https://app.test/"}); err != nil {
			t.Fatal(err)
		}
		return
	}
	root := t.TempDir()
	runtime := filepath.Join(root, "runtime")
	ws := filepath.Join(root, "ws")
	socks := filepath.Join(root, "socks")
	if err := os.Mkdir(runtime, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(ws, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(socks, 0700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestBrowserSignalMovesDownloadsAndRemovesProfile$")
	cmd.Env = append(os.Environ(), "GEKKO_BROWSER_SIGNAL_CHILD=1", "GEKKO_BROWSER_RUNTIME="+runtime, "GEKKO_BROWSER_WS="+ws, "GEKKO_BROWSER_SOCKS="+socks)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		matches, _ := filepath.Glob(filepath.Join(runtime, "op-browser-*", "downloads", "proof.txt"))
		if len(matches) == 1 {
			break
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			t.Fatal("browser stub no inició")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(filepath.Join(ws, "loot", "downloads", "proof.txt")); err != nil || string(raw) != "proof" {
		t.Fatalf("download=%q err=%v", raw, err)
	}
	rawPID, err := os.ReadFile(filepath.Join(runtime, "hijo.pid"))
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(rawPID)))
	if err != nil {
		t.Fatal(err)
	}
	if syscall.Kill(pid, 0) == nil {
		_ = syscall.Kill(pid, syscall.SIGKILL)
		t.Fatal("el binario lanzado por el script del navegador sobrevivió al cierre")
	}
	if matches, _ := filepath.Glob(filepath.Join(runtime, "op-browser-*")); len(matches) != 0 {
		t.Fatalf("perfil temporal conservado: %v", matches)
	}
}

func TestFindBrowserAndDownloads(t *testing.T) {
	dir := t.TempDir()
	browser := filepath.Join(dir, "brave-browser")
	if err := os.WriteFile(browser, []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if got, err := findBrowser(browser); err != nil || got != browser {
		t.Fatalf("%s %v", got, err)
	}
	wrapper := filepath.Join(dir, "chromium")
	if err := os.WriteFile(wrapper, []byte("#!/bin/sh\nexec snap run chromium \"$@\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := findBrowser(wrapper); err == nil {
		t.Fatal("accepted snap wrapper")
	}
	src := filepath.Join(dir, "src")
	ws := filepath.Join(dir, "ws")
	os.Mkdir(src, 0700)
	os.Mkdir(ws, 0700)
	os.WriteFile(filepath.Join(src, "proof.txt"), []byte("proof"), 0600)
	if !moveDownloadsSafe(src, ws) {
		t.Fatal("move failed")
	}
	raw, err := os.ReadFile(filepath.Join(ws, "loot", "downloads", "proof.txt"))
	if err != nil || string(raw) != "proof" {
		t.Fatalf("%q %v", raw, err)
	}
	bad := filepath.Join(dir, "bad")
	os.Mkdir(bad, 0700)
	os.Symlink(src, filepath.Join(bad, "loot"))
	if moveDownloadsSafe(src, bad) {
		t.Fatal("followed loot symlink")
	}
}
