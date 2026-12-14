package integrity

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Zagorsky17/ServerSecurityGo/internal/procfs"
	"github.com/Zagorsky17/ServerSecurityGo/internal/safefile"
)

// Owners — локальная принадлежность файлам dpkg, не доказательство подлинности.
// nil означает неизвестную/неполную базу; отрицательные выводы запрещены.
func Owners(hostRoot string) (map[string]bool, error) {
	return owners(hostRoot, nil, true)
}

// OwnersFor возвращает принадлежность только запрошенных путей; nil при неполной базе.
func OwnersFor(hostRoot string, paths map[string]bool) (map[string]bool, error) {
	return owners(hostRoot, paths, false)
}

// OwnersIncluding добавляет исполняемые файлы к обычной выборке за один проход базы.
func OwnersIncluding(hostRoot string, paths map[string]bool) (map[string]bool, error) {
	return owners(hostRoot, paths, true)
}

func owners(hostRoot string, paths map[string]bool, standard bool) (map[string]bool, error) {
	return (*OwnerCache)(nil).lookup(context.Background(), hostRoot, paths, standard)
}

// Один кеш на сканер. Вызывается под блокировкой сканирования.
type OwnerCache struct {
	checked          time.Time
	files            map[string]string
	owned, requested map[string]bool
}

func (c *OwnerCache) Lookup(ctx context.Context, root string, paths map[string]bool) (map[string]bool, error) {
	return c.lookup(ctx, root, paths, true)
}

func (c *OwnerCache) valid(ctx context.Context, root *os.Root, paths map[string]bool) bool {
	if c == nil || c.owned == nil || time.Since(c.checked) >= 5*time.Minute {
		return false
	}
	for path := range paths {
		if !c.requested[path] {
			return false
		}
	}
	for name, stamp := range c.files {
		if ctx.Err() != nil {
			return false
		}
		fi, err := root.Lstat(name)
		if errors.Is(err, os.ErrNotExist) && stamp == "absent" {
			continue
		}
		if err != nil || stamp == "" || stamp != procfs.FileIdentity(fi) {
			return false
		}
	}
	return true
}

func (c *OwnerCache) lookup(ctx context.Context, hostRoot string, paths map[string]bool, standard bool) (map[string]bool, error) {
	root, err := os.OpenRoot(hostRoot)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if err := packageLocks(root); err != nil {
		return nil, err
	}
	if c.valid(ctx, root, paths) {
		if err := packageLocks(root); err != nil {
			return nil, err
		}
		return c.owned, nil
	}
	if c != nil {
		*c = OwnerCache{}
	}
	files := map[string]string{}
	if c != nil {
		for _, name := range []string{"var/lib/dpkg/info", "bin", "sbin", "lib", "lib64"} {
			fi, err := root.Lstat(name)
			if errors.Is(err, os.ErrNotExist) {
				files[name] = "absent"
			} else if err != nil {
				return nil, err
			} else {
				files[name] = procfs.FileIdentity(fi)
			}
		}
	}
	budget := int64(64 << 20)
	read := func(p string) ([]byte, error) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		b, fi, err := safefile.ReadRooted(root, p, min(budget, 16<<20))
		if c != nil && err == nil {
			files[p] = procfs.FileIdentity(fi)
		}
		budget -= int64(len(b))
		return b, err
	}
	status, err := read("var/lib/dpkg/status")
	if err != nil {
		return nil, err
	}
	packages, err := installedPackages(string(status))
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(packages))
	for name := range packages {
		names = append(names, name)
	}
	slices.Sort(names)
	aliases := map[string]bool{}
	for _, dir := range []string{"bin", "sbin", "lib", "lib64"} {
		target, err := os.Readlink(filepath.Join(hostRoot, dir))
		aliases[dir] = err == nil && (target == "usr/"+dir || target == "/usr/"+dir)
	}
	owned := map[string]bool{}
	for _, name := range names {
		data, err := read("var/lib/dpkg/info/" + name + ".list")
		if errors.Is(err, os.ErrNotExist) {
			data, err = read("var/lib/dpkg/info/" + strings.Split(name, ":")[0] + ".list")
		}
		if err != nil {
			return nil, err
		}
		for line := range strings.SplitSeq(string(data), "\n") {
			if line == "" || line == "/." || line == "/" {
				continue
			}
			if !strings.HasPrefix(line, "/") || !validPath(line[1:]) {
				return nil, errDatabase
			}
			// Храним только пути, нужные новым проверкам.
			wanted := paths[line]
			for dir, alias := range aliases {
				if alias && (paths["/usr"+line] && strings.HasPrefix(line, "/"+dir+"/") || paths[strings.TrimPrefix(line, "/usr")] && strings.HasPrefix(line, "/usr/"+dir+"/")) {
					wanted = true
				}
			}
			if standard && (strings.Contains(line, ".so") || strings.Contains(line, "/systemd/") || strings.Contains(line, "/init.d/") || strings.Contains(line, "/rc")) {
				wanted = true
			}
			if !wanted {
				continue
			}
			line = strings.Clone(line)
			owned[line] = true
			for dir, alias := range aliases {
				if !alias {
					continue
				}
				if strings.HasPrefix(line, "/"+dir+"/") {
					owned["/usr"+line] = true
				}
				if strings.HasPrefix(line, "/usr/"+dir+"/") {
					owned[strings.TrimPrefix(line, "/usr")] = true
				}
			}
			if len(owned) > 200_000 {
				return nil, safefile.ErrTooLarge
			}
		}
	}
	if err := packageLocks(root); err != nil {
		return nil, err
	}
	if c != nil && files["var/lib/dpkg/status"] != "" {
		next := OwnerCache{checked: time.Now(), files: files, requested: paths, owned: owned}
		if !next.valid(ctx, root, paths) {
			return nil, errDatabase
		}
		cost := 0
		for k, v := range files {
			cost += len(k) + len(v) + 64
		}
		for k := range owned {
			cost += len(k) + 48
		}
		for k := range paths {
			cost += len(k) + 48
		}
		if cost <= 8<<20 {
			*c = next
		}
	}
	return owned, nil
}
