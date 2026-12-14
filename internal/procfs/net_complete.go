package procfs

import (
	"context"
	"path/filepath"

	"github.com/Zagorsky17/ServerSecurityGo/internal/model"
)

func NetTablesComplete(root string) bool {
	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6"} {
		if walkTable(context.Background(), filepath.Join(root, "net", proto), proto, "", func(model.Socket) bool { return true }) != nil {
			return false
		}
	}
	return true
}
