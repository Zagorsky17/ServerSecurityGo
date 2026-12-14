package procfs

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/Zagorsky17/ServerSecurityGo/internal/i18n"
	"github.com/Zagorsky17/ServerSecurityGo/internal/model"
	"github.com/Zagorsky17/ServerSecurityGo/internal/safefile"
)

// tcpStates — коды состояний TCP из include/net/tcp_states.h.
var tcpStates = map[string]string{
	"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1",
	"05": "FIN_WAIT2", "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT",
	"09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING", "0C": "NEW_SYN_RECV",
}

// Один бюджет на все сетевые пространства имён.
const DefaultMaxSockets = 100_000

type SocketTables struct {
	Sockets []model.Socket
	Dropped int
	Issues  []i18n.Msg
	replace int
}

func listener(s model.Socket) bool {
	return s.Proto != "unix" && (s.State == "LISTEN" || s.State == "UNCONN")
}

func (t *SocketTables) add(s model.Socket, limit int) {
	if len(t.Sockets) < limit {
		t.Sockets = append(t.Sockets, s)
		return
	}
	t.Dropped++
	if !listener(s) {
		return
	}
	for t.replace < len(t.Sockets) {
		i := t.replace
		t.replace++
		if !listener(t.Sockets[i]) {
			t.Sockets[i] = s
			return
		}
	}
}

func (f *FS) ReadNetTables(pid int, ns string) ([]model.Socket, int) {
	var t SocketTables
	f.AppendNetTables(context.Background(), pid, ns, &t)
	return t.Sockets, t.Dropped
}

func (f *FS) AppendNetTables(ctx context.Context, pid int, ns string, t *SocketTables) {
	base := f.path("net")
	if pid > 0 {
		base = f.path(strconv.Itoa(pid), "net")
	}
	limit := f.MaxSockets
	if limit <= 0 {
		limit = DefaultMaxSockets
	}
	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6", "unix"} {
		if ctx.Err() != nil {
			return
		}
		path := base + "/" + proto
		err := walkTable(ctx, path, proto, ns, func(s model.Socket) bool { t.add(s, limit); return true })
		if err == nil {
			continue
		}
		key := "warn.table_read"
		switch {
		case errors.Is(err, os.ErrNotExist):
			key = "warn.table_missing"
		case errors.Is(err, os.ErrPermission):
			key = "warn.table_denied"
		case errors.Is(err, os.ErrInvalid):
			key = "warn.table_invalid"
		}
		if len(t.Issues) < 32 {
			t.Issues = append(t.Issues, i18n.T(key, path))
		} else if len(t.Issues) == 32 {
			t.Issues = append(t.Issues, i18n.T("warn.table_more"))
		}
	}
}

func walkTable(ctx context.Context, path, proto, ns string, visit func(model.Socket) bool) error {
	file, _, err := safefile.Open(path, true)
	if err != nil {
		return err
	}
	defer file.Close()
	return scanTable(ctx, file, proto, ns, visit)
}

func scanTable(ctx context.Context, r io.Reader, proto, ns string, visit func(model.Socket) bool) error {
	sc := bufio.NewScanner(r)
	header := "local_address"
	if proto == "unix" {
		header = "Inode"
	}
	var malformed bool
	if !sc.Scan() || !strings.Contains(sc.Text(), header) {
		malformed = true
	}
	for sc.Scan() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		sk, ok := parseSocket(sc.Text(), proto, ns)
		if !ok {
			malformed = true
			continue
		}
		if !visit(sk) {
			break
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if malformed {
		return os.ErrInvalid
	}
	return nil
}

func ParseNetTable(data, proto, ns string) []model.Socket {
	var out []model.Socket
	_ = scanTable(context.Background(), strings.NewReader(data), proto, ns, func(s model.Socket) bool { out = append(out, s); return true })
	return out
}

func parseSocket(line, proto, netns string) (model.Socket, bool) {
	f := strings.Fields(line)
	if proto == "unix" {
		if len(f) < 7 {
			return model.Socket{}, false
		}
		inode, err := strconv.ParseUint(f[6], 10, 64)
		sk := model.Socket{Proto: proto, Inode: inode, NetNS: netns, UID: -1}
		if len(f) >= 8 {
			if len(f[7]) > 256 {
				return model.Socket{}, false
			}
			sk.Path = strings.Clone(f[7])
		}
		if f[3] == "00010000" {
			sk.State = "LISTEN"
		}
		return sk, err == nil
	}
	if len(f) < 10 {
		return model.Socket{}, false
	}
	la, lp, ok1 := parseHexAddr(f[1])
	ra, rp, ok2 := parseHexAddr(f[2])
	if !ok1 || !ok2 {
		return model.Socket{}, false
	}
	uid, uidErr := strconv.Atoi(f[7])
	inode, inoErr := strconv.ParseUint(f[9], 10, 64)
	// tx_queue:rx_queue — шестнадцатеричные. У слушающего сокета это
	// предел очереди accept и её текущая длина.
	tx, rx, _ := strings.Cut(f[4], ":")
	txq, txErr := strconv.ParseUint(tx, 16, 64)
	rxq, rxErr := strconv.ParseUint(rx, 16, 64)
	if txErr != nil || rxErr != nil {
		return model.Socket{}, false
	}
	state := tcpStates[strings.ToUpper(f[3])]
	if strings.HasPrefix(proto, "udp") {
		// У UDP «07» означает несоединённый сокет, «01» — connect().
		switch strings.ToUpper(f[3]) {
		case "07":
			state = "UNCONN"
		case "01":
			state = "ESTABLISHED"
		}
	}
	if state == "" || uidErr != nil || inoErr != nil || uid < 0 {
		return model.Socket{}, false
	}
	return model.Socket{Proto: proto, LocalAddr: la, LocalPort: lp, RemoteAddr: ra, RemotePort: rp, State: state, UID: uid, Inode: inode, NetNS: netns, TxQueue: txq, RxQueue: rxq}, true
}

// SocketOwner возвращает UID владельца TCP-сокета с локальным адресом
// local и удалённым remote из таблиц /proc/net/tcp и tcp6 пространства
// имён самого сканера. Для TCP нет SO_PEERCRED, поэтому служба так узнаёт,
// какой пользователь подключился к ней по loopback: клиентский сокет — это
// строка, где local — адрес клиента, а remote — адрес службы.
// false — сокет не найден (соединение уже закрыто или /proc недоступен).
func (f *FS) SocketOwner(local, remote netip.AddrPort) (int, bool) {
	for _, proto := range []string{"tcp", "tcp6"} {
		uid, found := 0, false
		_ = walkTable(context.Background(), f.path("net", proto), proto, "", func(s model.Socket) bool {
			if sameAddrPort(s.LocalAddr, s.LocalPort, local) && sameAddrPort(s.RemoteAddr, s.RemotePort, remote) {
				uid, found = s.UID, true
			}
			return !found
		})
		if found {
			return uid, true
		}
	}
	return 0, false
}

// sameAddrPort сравнивает адрес из таблицы с ap; IPv4 в виде
// ::ffff:a.b.c.d (сокеты tcp6 с двойным стеком) равен a.b.c.d.
func sameAddrPort(addr string, port int, ap netip.AddrPort) bool {
	a, err := netip.ParseAddr(addr)
	return err == nil && port == int(ap.Port()) && a.Unmap() == ap.Addr().Unmap()
}

// ParseUnixTable разбирает /proc/net/unix.
// Формат: Num RefCount Protocol Flags Type St Inode [Path]
func ParseUnixTable(data, netns string) []model.Socket {
	return ParseNetTable(data, "unix", netns)
}

// parseHexAddr разбирает адрес вида «0100007F:1F90». IPv4 записан как
// одно 32-битное слово в порядке байтов хоста (little-endian), IPv6 —
// как четыре таких слова.
func parseHexAddr(s string) (string, int, bool) {
	host, port, ok := strings.Cut(s, ":")
	if !ok {
		return "", 0, false
	}
	p, err := strconv.ParseUint(port, 16, 16)
	if err != nil {
		return "", 0, false
	}
	b, err := hex.DecodeString(host)
	if err != nil || (len(b) != 4 && len(b) != 16) {
		return "", 0, false
	}
	// Разворачиваем байты внутри каждого 32-битного слова.
	for i := 0; i < len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	return net.IP(b).String(), int(p), true
}
