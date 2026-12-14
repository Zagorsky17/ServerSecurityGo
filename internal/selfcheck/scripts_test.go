package selfcheck

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func shellEnv(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	// На macOS нет sha256sum, но есть совместимый shasum из системы.
	if _, err := exec.LookPath("sha256sum"); err != nil {
		write(t, filepath.Join(dir, "sha256sum"), "#!/bin/sh\nexec shasum -a 256 \"$@\"\n")
		os.Chmod(filepath.Join(dir, "sha256sum"), 0700)
	}
	return dir + string(os.PathListSeparator) + os.Getenv("PATH")
}

func TestInstallerBaselineAtomicAndCompatible(t *testing.T) {
	f := setup(t)
	app := filepath.Join(f.root, "app")
	write(t, filepath.Join(app, "bin/serversecuritygo"), "executable")
	write(t, f.unit+".d/with spaces.conf", "[Service]\nNice=10\n")
	lib, err := filepath.Abs("../../scripts/lib.sh")
	if err != nil {
		t.Fatal(err)
	}
	run := func() error {
		cmd := exec.Command("bash", "-c", `. "$1"; APP_DIR="$2"; DATA_DIR="$3"; write_self_baseline "$4"`, "test", lib, app, filepath.Dir(f.baseline), f.root)
		cmd.Env = append(os.Environ(), "PATH="+shellEnv(t))
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Log(string(out))
		}
		return err
	}
	if err := run(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(f.baseline)
	if err != nil {
		t.Fatal(err)
	}
	baseline, err := parseBaseline(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(baseline) != 3 {
		t.Fatal(baseline)
	}
	f.opt.Executable = filepath.Join(app, "bin/serversecuritygo")
	m := New(f.opt)
	if len(ids(m)) != 0 {
		t.Fatal(ids(m))
	}
	fi, _ := os.Stat(f.baseline)
	if fi.Mode().Perm() != 0600 {
		t.Fatal(fi.Mode())
	}
	// Ошибка не затирает рабочий эталон и не оставляет временный файл.
	write(t, f.unit, strings.Repeat("x", (1<<20)+1))
	if err := run(); err == nil {
		t.Fatal("oversized unit accepted")
	}
	current, _ := os.ReadFile(f.baseline)
	if string(current) != string(data) {
		t.Fatal("baseline destroyed after failure")
	}
	files, _ := filepath.Glob(filepath.Join(filepath.Dir(f.baseline), ".self.sha256.*"))
	if len(files) != 0 {
		t.Fatal("temporary files left", files)
	}
}

func TestUpdateAndRollbackLifecycle(t *testing.T) {
	for _, active := range []string{"true", "false"} {
		for _, failure := range []string{"", "restart", "baseline", "checkout"} {
			if active == "false" && (failure == "restart" || failure == "checkout") {
				continue
			}
			t.Run("active="+active+"/failure="+failure, func(t *testing.T) {
				f := setup(t)
				app := filepath.Join(f.root, "app")
				scripts := filepath.Join(app, "scripts")
				os.MkdirAll(filepath.Join(app, ".git"), 0700)
				old := "#!/bin/sh\necho old\n"
				newBin := "#!/bin/sh\necho new\n"
				write(t, filepath.Join(app, "bin/serversecuritygo"), old)
				os.Chmod(filepath.Join(app, "bin/serversecuritygo"), 0700)
				write(t, filepath.Join(f.root, "new-binary"), newBin)
				os.Chmod(filepath.Join(f.root, "new-binary"), 0700)
				write(t, filepath.Join(app, "deploy/serversecuritygo.service"), "new unit")
				write(t, filepath.Join(f.root, "old-unit"), "old unit")
				write(t, f.unit, "old unit")
				f.binary = filepath.Join(app, "bin/serversecuritygo")
				f.baselineNow(t)
				original, _ := os.ReadFile(f.baseline)
				lib, err := os.ReadFile("../../scripts/lib.sh")
				if err != nil {
					t.Fatal(err)
				}
				// Используем реальные функции работы с эталоном и реальные update/rollback;
				// заменяем только границы системы: systemctl, git и получение бинарника.
				lib = []byte(strings.Replace(string(lib), "write_self_baseline() (", "real_write_self_baseline() (", 1))
				lib = append(lib, []byte(`
APP_DIR="$TEST_ROOT/app"
DATA_DIR="$TEST_ROOT/var/lib/serversecuritygo"
UNIT_PATH="$TEST_ROOT/etc/systemd/system/serversecuritygo.service"
require_root() { :; }
require_systemd() { :; }
obtain_binary() { cp "$TEST_ROOT/new-binary" "$1"; }
install_unit() { cp "$APP_DIR/deploy/serversecuritygo.service" "$UNIT_PATH"; }
install_link() { :; }
health_check() { :; }
journalctl() { :; }
systemctl() {
  echo "$*" >> "$TEST_ROOT/calls"
  if [ "$1" = is-active ]; then [ "$TEST_ACTIVE" = true ]; return $?; fi
  if [ "$1" = restart ] && { [ "$TEST_FAILURE" = restart ] || [ "$TEST_FAILURE" = checkout ]; } && [ ! -e "$TEST_ROOT/failed-once" ]; then
    touch "$TEST_ROOT/failed-once"; return 1
  fi
}
git() { if [ "$TEST_FAILURE" = checkout ]; then return 1; fi; cp "$TEST_ROOT/old-unit" "$APP_DIR/deploy/serversecuritygo.service"; }
write_self_baseline() {
  if [ "$TEST_FAILURE" = baseline ]; then return 1; fi
  real_write_self_baseline "$TEST_ROOT"
}
`)...)
				write(t, filepath.Join(scripts, "lib.sh"), string(lib))
				for _, name := range []string{"update.sh", "rollback.sh"} {
					data, err := os.ReadFile("../../scripts/" + name)
					if err != nil {
						t.Fatal(err)
					}
					write(t, filepath.Join(scripts, name), string(data))
				}
				run := func(name string, args ...string) error {
					cmd := exec.Command("bash", append([]string{filepath.Join(scripts, name)}, args...)...)
					cmd.Env = append(os.Environ(), "TEST_ROOT="+f.root, "TEST_FAILURE="+failure, "TEST_ACTIVE="+active, "PATH="+shellEnv(t))
					out, err := cmd.CombinedOutput()
					if err != nil {
						t.Log(string(out))
					}
					return err
				}
				err = run("update.sh", "--apply", "", "old-ref")
				if (err != nil) != (failure != "") {
					t.Fatalf("update error %v", err)
				}
				if failure == "" {
					got, _ := os.ReadFile(f.binary)
					if string(got) != newBin {
						t.Fatal("update did not install binary")
					}
					f.opt.Executable = f.binary
					if got := ids(New(f.opt)); len(got) != 0 {
						t.Fatal("updated baseline", got)
					}
					if err := run("rollback.sh"); err != nil {
						t.Fatal(err)
					}
				}
				got, _ := os.ReadFile(f.binary)
				if string(got) != old {
					t.Fatal("old binary not restored")
				}
				unit, _ := os.ReadFile(f.unit)
				if string(unit) != "old unit" {
					t.Fatal("old unit not restored")
				}
				restored, _ := os.ReadFile(f.baseline)
				if string(restored) != string(original) {
					t.Fatal("old baseline not restored")
				}
				calls, _ := os.ReadFile(filepath.Join(f.root, "calls"))
				if !strings.HasPrefix(string(calls), "is-active --quiet serversecuritygo\nstop serversecuritygo\n") {
					t.Fatal("changed files while service running", string(calls))
				}
				if active == "true" && !strings.HasSuffix(string(calls), "restart serversecuritygo\n") {
					t.Fatal("service left stopped", string(calls))
				}
				if active == "false" && strings.Contains(string(calls), "restart serversecuritygo") {
					t.Fatal("stopped service was started", string(calls))
				}
			})
		}
	}
}

func TestInstallerGoVersion(t *testing.T) {
	lib, err := filepath.Abs("../../scripts/lib.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		v  string
		ok bool
	}{{"go1.24.13", false}, {"go1.26.2", false}, {"go1.27.3", false}, {"go1.27.4", false}, {"go1.27.5", true}, {"go1.27.10", true}, {"go1.28.0", true}, {"go1.28rc1", false}, {"devel go1.28", false}, {"garbage", false}} {
		t.Run(tc.v, func(t *testing.T) {
			cmd := exec.Command("bash", "-c", `. "$1"; go() { printf '%s\n' "$TEST_GO_VERSION"; }; have_go`, "test", lib)
			cmd.Env = append(os.Environ(), "TEST_GO_VERSION="+tc.v)
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.ok {
				t.Fatalf("%v %s", err, out)
			}
		})
	}
}

func TestInstallerDoesNotStartBackgroundWork(t *testing.T) {
	dir := t.TempDir()
	app := filepath.Join(dir, "app")
	source, err := os.ReadFile("../../scripts/install.sh")
	if err != nil {
		t.Fatal(err)
	}
	// Пути установки и описания ОС изолированы; системные операции перехватывает стенд.
	script := strings.Replace(string(source), `APP_DIR="/opt/serversecuritygo"`, `APP_DIR="$TEST_APP"`, 1)
	script = strings.Replace(script, ". /etc/os-release", `. "$TEST_OS"`, 1)
	setup := `id(){ echo 0; }
git(){
 case " $* " in
   *" clone "*|*" fetch "*) command git -c "url.$TEST_REPO.insteadOf=$REPO_URL" "$@" ;;
   *) command git "$@" ;;
 esac
}
systemctl(){ echo "unexpected systemctl: $*" >&2; exit 9; }
`
	lib := `require_systemd(){ :; }
install_unit(){ echo unit >> "$TEST_CALLS"; }
install_link(){ echo link >> "$TEST_CALLS"; }
write_self_baseline(){ echo self >> "$TEST_CALLS"; }
log(){ :; }
obtain_binary(){
 cat > "$1" <<'BIN'
#!/bin/sh
[ "$1" = version ] || exit 8
echo fixture
BIN
 chmod 700 "$1"
}
`
	for name, body := range map[string]string{"install.sh": setup + script, "lib.sh": lib, "os-release": "ID=debian\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	repo := filepath.Join(dir, "fixture")
	cmd := exec.Command("bash", "-ec", `
 git init -q "$1"
 cd "$1"
 mkdir scripts
 cp ../lib.sh scripts/lib.sh
 echo SSG_LISTEN_ADDR=off >.env.example
 printf 'bin/\n.env\nallowlist.json\n' >.gitignore
 git add .
 git -c user.name=test -c user.email=test@example.com -c commit.gpgsign=false commit -qm fixture
 git tag v1.2.0
 echo updated >revision
 git add revision
 git -c user.name=test -c user.email=test@example.com -c commit.gpgsign=false commit -qm update
 git tag v1.2.1
 `, "test", repo)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("fixture %v: %s", err, out)
	}
	install := func(path string, ok bool) {
		t.Helper()
		cmd := exec.Command("bash", filepath.Join(dir, "install.sh"))
		cmd.Env = append(os.Environ(), "SSG_VERSION=v1.2.1", "TEST_OS="+filepath.Join(dir, "os-release"), "TEST_APP="+path, "TEST_REPO="+repo, "TEST_CALLS="+filepath.Join(dir, "calls"), "GIT_ALLOW_PROTOCOL=file")
		if output, err := cmd.CombinedOutput(); (err == nil) != ok {
			t.Fatalf("install %s: %v: %s", path, err, output)
		}
	}
	install(app, true)
	install(app, false)
	calls, err := os.ReadFile(filepath.Join(dir, "calls"))
	if err != nil || string(calls) != "unit\nlink\nself\n" {
		t.Fatalf("installation incomplete: %s, %v", calls, err)
	}
	st, err := os.Stat(filepath.Join(app, ".env"))
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("configuration permissions: %v, %v", st, err)
	}
	for _, item := range []string{"clean", ".env", "allowlist.json", "bin/serversecuritygo", "scripts/lib.sh", "foreign", "symlink"} {
		t.Run(item, func(t *testing.T) {
			target := filepath.Join(t.TempDir(), "app")
			cmd := exec.Command("bash", "-ec", `
    git clone -q --branch v1.2.0 "$1" "$2"
    cd "$2"
    git remote set-url origin https://github.com/Zagorsky17/ServerSecurityGo.git
    mkdir bin
   `, "test", repo, target)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("clone %v: %s", err, out)
			}
			switch item {
			case "foreign":
				if err := exec.Command("git", "-C", target, "remote", "set-url", "origin", "https://example.com/other.git").Run(); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink(target, target+"-link"); err != nil {
					t.Fatal(err)
				}
				target += "-link"
			case "clean":
			default:
				write(t, filepath.Join(target, item), "preserve")
			}
			install(target, item == "clean")
			_, err := os.Stat(filepath.Join(target, "revision"))
			if (err == nil) != (item == "clean") {
				t.Fatal("unexpected checkout", err)
			}
			if item != "clean" && item != "foreign" && item != "symlink" {
				if b, err := os.ReadFile(filepath.Join(target, item)); err != nil || string(b) != "preserve" {
					t.Fatal("changed user file", err)
				}
			}
		})
	}
}

func TestReleaseVerificationBeforeExecution(t *testing.T) {
	lib, err := filepath.Abs("../../scripts/lib.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"valid", "checksum", "signature", "commit", "version", "missing", "no-cli", "old-cli", "bad-archive", "offline", "bad-proof"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			cmd := exec.Command("bash", "-c", `
 set -euo pipefail
 . "$1"
 cd "$TMPDIR"
 have_go(){ return 1; }
 detect_arch(){ echo amd64; }
 git(){ [[ "$MODE" != commit ]] && printf '%040d\n' 1; }
 curl(){
  if [[ "${!#}" == https://github.com/cli/cli/releases/* ]]; then
    [[ "$MODE" != offline ]] || return 1
    while [[ "$1" != -o ]]; do shift; done
    local name="${!#}"
    name="${name##*/}"
    mkdir -p "${name%.tar.gz}/bin"
    printf '%s\n' '#!/bin/sh' 'touch verified' '[ "$MODE" != bad-proof ]' >"${name%.tar.gz}/bin/gh"
    tar -czf "$2" "${name%.tar.gz}/bin/gh"
    return
  fi
  local path="$5"
  case "$path" in
    */SHA256SUMS)
      (cd "$(dirname "$path")" && sha256sum serversecuritygo-linux-amd64 > SHA256SUMS)
      if [[ "$MODE" == checksum ]]; then echo invalid >> "$(dirname "$path")/serversecuritygo-linux-amd64"; fi ;;
    */provenance.json)
      [[ "$MODE" != missing ]] || return 1
      echo '{}' > "$path" ;;
    *) printf '%s\n' '#!/bin/sh' 'touch executed' 'echo "serversecuritygo v1 (test)"' > "$path" ;;
  esac
 }
 gh(){
  case "$MODE" in
   no-cli|bad-archive|offline|bad-proof) return 127 ;;
   old-cli) echo "attestation verify --bundle"; return 0 ;;
  esac
  if [[ "$*" == "attestation verify --help" ]]; then echo "--source-digest --deny-self-hosted-runners --signer-workflow --source-ref"; return; fi
  [[ "$*" == "attestation verify "* && "$*" == *" --bundle "*" --repo $REPO_SLUG --signer-workflow $REPO_SLUG/.github/workflows/release.yml --source-ref refs/tags/$TAG --source-digest 0000000000000000000000000000000000000001 --deny-self-hosted-runners" && "$MODE" != signature ]]
 }
 sha256sum(){
  if [[ "$1" == -c && "$MODE" != bad-archive ]]; then
   grep -Eq '^[0-9a-f]{64}  .*/gh.tar.gz$'
  else
   command sha256sum "$@"
  fi
 }
 TAG=v1
 if [[ "$MODE" == version ]]; then TAG=v2; fi
 obtain_binary "$TMPDIR/new" "$TAG"
 `, "test", lib)
			cmd.Env = append(os.Environ(), "MODE="+mode, "PATH="+shellEnv(t), "TMPDIR="+dir)
			out, err := cmd.CombinedOutput()
			_, statErr := os.Stat(filepath.Join(dir, "executed"))
			ok := mode == "valid" || mode == "no-cli" || mode == "old-cli"
			_, verifyErr := os.Stat(filepath.Join(dir, "verified"))
			tmp, _ := filepath.Glob(filepath.Join(dir, ".ssg.*"))
			if len(tmp) > 0 || (verifyErr == nil) != (mode == "no-cli" || mode == "old-cli" || mode == "bad-proof") {
				t.Fatalf("verifier %v temporary files %v: %s", verifyErr, tmp, out)
			}
			if (err == nil) != ok || (statErr == nil) != (ok || mode == "version") {
				t.Fatalf("err=%v executed=%v: %s", err, statErr == nil, out)
			}
		})
	}
}
