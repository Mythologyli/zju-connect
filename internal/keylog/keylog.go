package keylog

import (
	"github.com/mythologyli/zju-connect/internal/privatefile"
	"io"
)

func Open(path string) (io.WriteCloser, error) {
	if path == "" {
		return nil, nil
	}
	return privatefile.Open(path)
}
