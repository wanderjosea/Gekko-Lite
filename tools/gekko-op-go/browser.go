package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

var browserNames = []string{"chromium", "chromium-browser", "brave-browser", "brave", "google-chrome", "google-chrome-stable"}
var startBrowserDaemon = startDaemon

func validateBrowserURL(raw string) error {
	if raw == "" || strings.HasPrefix(raw, "-") {
		return errors.New("URL de browser inválida")
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("browser sólo acepta URL http/https con host")
	}
	return nil
}

func findBrowser(explicit string) (string, error) {
	candidate := explicit
	if candidate == "" {
		for _, name := range browserNames {
			if path, err := exec.LookPath(name); err == nil {
				candidate = path
				break
			}
		}
	}
	if candidate == "" {
		return "", errors.New("no se encontró Chromium, Brave o Google Chrome compatible")
	}
	real, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", errors.New("no se pudo abrir el navegador")
	}
	base := filepath.Base(real)
	allowed := false
	for _, name := range browserNames {
		if base == name {
			allowed = true
		}
	}
	if !allowed || strings.HasPrefix(real, "/snap/") || strings.HasPrefix(real, "/var/lib/flatpak/") {
		return "", errors.New("el navegador debe ser un ejecutable Chromium compatible, no un wrapper Snap/Flatpak")
	}
	st, err := os.Stat(real)
	if err != nil || !st.Mode().IsRegular() || st.Mode()&0111 == 0 {
		return "", errors.New("el navegador debe ser ejecutable regular")
	}
	f, err := os.Open(real)
	if err != nil {
		return "", err
	}
	head := make([]byte, 256)
	n, _ := f.Read(head)
	f.Close()
	text := string(head[:n])
	if strings.HasPrefix(text, "#!") && (strings.Contains(text, "snap") || strings.Contains(text, "flatpak")) {
		return "", errors.New("wrappers Snap/Flatpak no están soportados")
	}
	return real, nil
}

func browserArgv(browser, profile, downloads string, port int, rawURL string) []string {
	args := []string{browser, "--user-data-dir=" + profile, fmt.Sprintf("--proxy-server=socks5://127.0.0.1:%d", port), "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1", "--proxy-bypass-list=<-loopback>", "--disable-quic", "--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "--disable-background-networking", "--no-first-run", "--no-default-browser-check", "--disable-sync", "--disable-component-update", "--no-pings", "--disable-domain-reliability", "--disable-breakpad", "--disable-features=MediaRouter", "--new-window", "--"}
	if rawURL != "" {
		args = append(args, rawURL)
	}
	return args
}

func browserPreferences(downloads string) map[string]any {
	return map[string]any{"download": map[string]any{"default_directory": downloads, "prompt_for_download": false}, "safebrowsing": map[string]any{"enabled": false}, "alternate_error_pages": map[string]any{"enabled": false}, "net": map[string]any{"network_prediction_options": 2}, "search": map[string]any{"suggest_enabled": false}, "signin": map[string]any{"allowed": false}}
}

func privateTempBase() (string, error) {
	if runtime := os.Getenv("XDG_RUNTIME_DIR"); runtime != "" {
		if st, err := os.Lstat(runtime); err == nil && st.IsDir() && st.Mode().Perm() == 0700 && st.Sys().(*syscall.Stat_t).Uid == uint32(os.Getuid()) {
			return runtime, nil
		}
	}
	base := filepath.Join(os.Getenv("HOME"), ".cache", "gekko")
	if x := os.Getenv("XDG_CACHE_HOME"); x != "" {
		base = filepath.Join(x, "gekko")
	}
	if err := os.MkdirAll(base, 0700); err != nil {
		return "", err
	}
	if err := os.Chmod(base, 0700); err != nil {
		return "", err
	}
	return base, nil
}

func sweepBrowserDirs(base string) {
	basefd, err := openCloexec(base, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return
	}
	defer syscall.Close(basefd)
	entries, err := os.ReadDir(base)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), "op-browser-") {
			continue
		}
		dirfd, err := openatCloexec(basefd, entry.Name(), syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			continue
		}
		var st syscall.Stat_t
		if syscall.Fstat(dirfd, &st) != nil || st.Uid != uint32(os.Getuid()) {
			syscall.Close(dirfd)
			continue
		}
		lockfd, err := openatCloexec(dirfd, "owner.lock", syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW, 0600)
		if err != nil {
			syscall.Close(dirfd)
			continue
		}
		lock := os.NewFile(uintptr(lockfd), "owner.lock")
		if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
			lock.Close()
			syscall.Close(dirfd)
			continue
		}
		downloadsfd, openErr := openatCloexec(dirfd, "downloads", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
		items := []os.DirEntry(nil)
		if openErr == nil {
			downloads := os.NewFile(uintptr(downloadsfd), "downloads")
			items, _ = downloads.ReadDir(-1)
			downloads.Close()
		}
		path := filepath.Join(base, entry.Name())
		if len(items) > 0 {
			fmt.Fprintf(os.Stderr, "gekko-op-browser: aviso: descargas previas en cuarentena: %s\n", path)
		} else if openErr == nil {
			_ = os.RemoveAll(path)
		}
		lock.Close()
		syscall.Close(dirfd)
	}
}

func moveDownloadsSafe(downloads, workspace string) bool {
	sourcefd, err := openCloexec(downloads, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return false
	}
	source := os.NewFile(uintptr(sourcefd), "downloads")
	defer source.Close()
	wsfd, err := openCloexec(workspace, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return false
	}
	defer syscall.Close(wsfd)
	parent := wsfd
	opened := []int{}
	defer func() {
		for i := len(opened) - 1; i >= 0; i-- {
			syscall.Close(opened[i])
		}
	}()
	for _, name := range []string{"loot", "downloads"} {
		if err = syscall.Mkdirat(parent, name, 0700); err != nil && err != syscall.EEXIST {
			return false
		}
		fd, e := openatCloexec(parent, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
		if e != nil {
			return false
		}
		opened = append(opened, fd)
		parent = fd
	}
	items, err := source.ReadDir(-1)
	if err != nil {
		return false
	}
	for _, item := range items {
		name := item.Name()
		if name == "." || name == ".." || strings.Contains(name, "/") {
			return false
		}
		sfd, err := openatCloexec(sourcefd, name, syscall.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return false
		}
		var st syscall.Stat_t
		if syscall.Fstat(sfd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
			syscall.Close(sfd)
			return false
		}
		dfd, err := openatCloexec(parent, name, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW, 0600)
		if err != nil {
			syscall.Close(sfd)
			return false
		}
		src, dst := os.NewFile(uintptr(sfd), "src"), os.NewFile(uintptr(dfd), "dst")
		_, err = io.Copy(dst, src)
		e1, e2 := src.Close(), dst.Close()
		if err != nil || e1 != nil || e2 != nil {
			return false
		}
	}
	return true
}

// Brave y Chrome arrancan con un script que lanza el binario como hijo: esperar sólo al script dejaría la ventana abierta.
func stopGroup(pgid int) {
	_ = syscall.Kill(-pgid, syscall.SIGTERM)
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if syscall.Kill(-pgid, 0) != nil {
			return
		}
	}
	_ = syscall.Kill(-pgid, syscall.SIGKILL)
}

func runBrowserCommand(cmd *exec.Cmd, cleanup func(), downloads, workspace, temp string) error {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sig)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		cleanup()
		return err
	}
	wait := make(chan error, 1)
	go func() { wait <- cmd.Wait() }()
	var err error
	select {
	case err = <-wait:
	case <-sig:
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		select {
		case <-wait:
		case <-time.After(3 * time.Second):
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			<-wait
		}
	}
	stopGroup(cmd.Process.Pid)
	cleanup()
	if moveDownloadsSafe(downloads, workspace) {
		_ = os.RemoveAll(temp)
	} else {
		fmt.Fprintf(os.Stderr, "gekko-op-browser: descargas conservadas en cuarentena: %s\n", temp)
	}
	return err
}

func runBrowser(o browserOptions) error {
	if o.rawURL != "" {
		if err := validateBrowserURL(o.rawURL); err != nil {
			return err
		}
	}
	browser, err := findBrowser(os.Getenv("GEKKO_OP_BROWSER"))
	if err != nil {
		return err
	}
	base, err := privateTempBase()
	if err != nil {
		return err
	}
	sweepBrowserDirs(base)
	temp, err := os.MkdirTemp(base, "op-browser-")
	if err != nil {
		return err
	}
	_ = os.Chmod(temp, 0700)
	lockfd, err := openCloexec(filepath.Join(temp, "owner.lock"), syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	lock := os.NewFile(uintptr(lockfd), "owner.lock")
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	profile := filepath.Join(temp, "profile")
	downloads := filepath.Join(temp, "downloads")
	if err = os.MkdirAll(filepath.Join(profile, "Default"), 0700); err != nil {
		return err
	}
	if err = os.Mkdir(downloads, 0700); err != nil {
		return err
	}
	raw, _ := json.Marshal(browserPreferences(downloads))
	if err = os.WriteFile(filepath.Join(profile, "Default", "Preferences"), raw, 0600); err != nil {
		return err
	}
	ln, port, err := listenLoopback(o.port)
	if err != nil {
		_ = os.RemoveAll(temp)
		return err
	}
	p, err := startBrowserDaemon(o.opID, o.sockDir, o.policy, o.dns)
	if err != nil {
		ln.Close()
		_ = os.RemoveAll(temp)
		return err
	}
	go acceptLoop(ln, func(c net.Conn) { handleSOCKSBridge(c, port, p) })
	cmd := exec.Command(browserArgv(browser, profile, downloads, port, o.rawURL)[0], browserArgv(browser, profile, downloads, port, o.rawURL)[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return runBrowserCommand(cmd, func() { _ = ln.Close(); p.stop() }, downloads, o.workspace, temp)
}
