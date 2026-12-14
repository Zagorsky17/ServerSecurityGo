package integrity

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOwnersCompleteAndUnknown(t *testing.T) {
	root := t.TempDir()
	write := func(path, body string) {
		path = filepath.Join(root, path)
		os.MkdirAll(filepath.Dir(path), 0755)
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("var/lib/dpkg/status", "Package: test\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\n")
	write("var/lib/dpkg/info/test.list", "/usr/lib/libtest.so\n/etc/systemd/system/test.service\n/etc/init.d/test\n/usr/share/doc/test/copyright\n")
	if err := os.Symlink("usr/lib", filepath.Join(root, "lib")); err != nil {
		t.Fatal(err)
	}
	owners, err := Owners(root)
	if err != nil || !owners["/usr/lib/libtest.so"] || !owners["/lib/libtest.so"] || !owners["/etc/systemd/system/test.service"] || owners["/usr/share/doc/test/copyright"] {
		t.Fatalf("%v %v", owners, err)
	}
	write("var/lib/dpkg/info/test.list", "/usr/lib/libtest.so\n/../escape\n")
	owners, err = Owners(root)
	if err == nil || owners != nil {
		t.Fatal("partial database treated as complete")
	}
	os.Remove(filepath.Join(root, "var/lib/dpkg/info/test.list"))
	owners, err = Owners(root)
	if err == nil || owners != nil {
		t.Fatal("missing list treated as unowned")
	}
}

func TestOwnersForIncludesRequestedBinaryAndUsrMerge(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "var/lib/dpkg/info"), 0700)
	os.WriteFile(filepath.Join(root, "var/lib/dpkg/status"), []byte("Package: test\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\n"), 0600)
	os.WriteFile(filepath.Join(root, "var/lib/dpkg/info/test.list"), []byte("/bin/ping\n/usr/bin/other\n/usr/lib/test.so\n"), 0600)
	os.Symlink("usr/bin", filepath.Join(root, "bin"))
	combined, err := OwnersIncluding(root, map[string]bool{"/usr/bin/ping": true})
	if err != nil || !combined["/usr/bin/ping"] || !combined["/usr/lib/test.so"] || combined["/usr/bin/other"] {
		t.Fatal(combined, err)
	}
	got, e := OwnersFor(root, map[string]bool{"/usr/bin/ping": true})
	if e != nil || !got["/usr/bin/ping"] || got["/usr/bin/other"] || got["/usr/lib/test.so"] {
		t.Fatal(got, e)
	}
}

func TestOwnerCacheRechecksFilesAndSelection(t *testing.T) {
	root := t.TempDir()
	write(t, root, "var/lib/dpkg/status", "Package: test\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\n")
	file := "var/lib/dpkg/info/test.list"
	write(t, root, file, "/bin/x\n/bin/y\n")
	var c OwnerCache
	ctx := context.Background()
	x := map[string]bool{"/bin/x": true}
	if got, e := c.Lookup(ctx, root, x); e != nil || !got["/bin/x"] {
		t.Fatal(got, e)
	}
	first := c.checked
	if _, e := c.Lookup(ctx, root, x); e != nil || c.checked != first {
		t.Fatal("cache miss", e)
	}
	if got, e := c.Lookup(ctx, root, map[string]bool{"/bin/y": true}); e != nil || !got["/bin/y"] {
		t.Fatal(got, e)
	}
	c.checked = time.Now().Add(-6 * time.Minute)
	if _, e := c.Lookup(ctx, root, x); e != nil || time.Since(c.checked) > time.Minute {
		t.Fatal(e)
	}
	write(t, root, file, "/bin/z\n/bin/y\n")
	if got, e := c.Lookup(ctx, root, x); e != nil || got["/bin/x"] {
		t.Fatal(got, e)
	}
	write(t, root, file, "../bad\n")
	if got, e := c.Lookup(ctx, root, x); e == nil || got != nil {
		t.Fatal("invalid source accepted")
	}
}

func BenchmarkOwners(b *testing.B) {
	root := b.TempDir()
	dir := filepath.Join(root, "var/lib/dpkg")
	if err := os.MkdirAll(filepath.Join(dir, "info"), 0700); err != nil {
		b.Fatal(err)
	}
	var files strings.Builder
	for i := range 20000 {
		fmt.Fprintf(&files, "/usr/bin/program%d\n", i)
	}
	if err := os.WriteFile(filepath.Join(dir, "status"), []byte("Package: test\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\n"), 0600); err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "info/test.list"), []byte(files.String()), 0600); err != nil {
		b.Fatal(err)
	}
	paths := map[string]bool{"/usr/bin/program19999": true}
	for _, cached := range []bool{false, true} {
		b.Run(fmt.Sprintf("cached=%v", cached), func(b *testing.B) {
			var c OwnerCache
			if _, err := c.Lookup(b.Context(), root, paths); err != nil {
				b.Fatal(err)
			}
			for b.Loop() {
				var got map[string]bool
				var err error
				if cached {
					got, err = c.Lookup(b.Context(), root, paths)
				} else {
					got, err = OwnersIncluding(root, paths)
				}
				if err != nil || !got["/usr/bin/program19999"] {
					b.Fatal(err)
				}
			}
		})
	}
}
