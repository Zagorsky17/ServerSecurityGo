package procfs

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Zagorsky17/ServerSecurityGo/internal/model"
)

func TestNetTablesCompleteRejectsMissingAndMalformed(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "net"), 0700)
	if NetTablesComplete(root) {
		t.Fatal("missing accepted")
	}
	for _, n := range []string{"tcp", "tcp6", "udp", "udp6"} {
		os.WriteFile(filepath.Join(root, "net", n), []byte("sl local_address rem_address st\n"), 0600)
	}
	if !NetTablesComplete(root) {
		t.Fatal("empty valid tables rejected")
	}
	os.WriteFile(filepath.Join(root, "net/tcp"), []byte("sl local_address rem_address st\nmalformed\n"), 0600)
	if NetTablesComplete(root) {
		t.Fatal("malformed accepted")
	}
}

func TestSharedSocketLimitPrefersListeners(t *testing.T) {
	fs := New(t.TempDir(), "/")
	fs.MaxSockets = 1
	var tables SocketTables
	for i, state := range []string{"01", "0A"} {
		dir := fs.path(strconv.Itoa(i+1), "net")
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		data := "sl local_address rem_address st\n0: 00000000:0035 00000000:0000 " + state + " 0:0 0:0 0 0 0 999 2\n"
		if err := os.WriteFile(filepath.Join(dir, "tcp"), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		fs.AppendNetTables(context.Background(), i+1, dir, &tables)
	}
	if len(tables.Sockets) != 1 || tables.Sockets[0].State != "LISTEN" || tables.Dropped != 1 || len(tables.Issues) != 8 {
		t.Fatal(tables)
	}
}

func TestStreamReportsInvalidRowsAndCancellation(t *testing.T) {
	header := "sl local_address rem_address st\n"
	row := "0: 00000000:0035 00000000:0000 01 0:0 0:0 0 0 0 999 2\n"
	n := 0
	visit := func(s model.Socket) bool { n++; return true }
	if err := scanTable(t.Context(), strings.NewReader(header+strings.Replace(row, " 0:0 ", " bad ", 1)+row), "tcp", "", visit); err == nil || n != 1 {
		t.Fatal(err, n)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := scanTable(ctx, strings.NewReader(header+row), "tcp", "", visit); err != context.Canceled || n != 1 {
		t.Fatal(err, n)
	}
}
