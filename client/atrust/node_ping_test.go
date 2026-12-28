package atrust

import (
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestNodePingReplyVariants(t *testing.T) {
	const hello = "\x05\x85"
	for _, tt := range []struct {
		name  string
		reply string
		want  bool
	}{
		{"direct", nodePingResult, true},
		{"prefixed", hello + nodePingResult, true},
		{"closed", "", false},
		{"short", "T", false},
		{"hello only", hello, false},
		{"truncated direct", nodePingResult[:len(nodePingResult)-1], false},
		{"truncated prefixed", hello + nodePingResult[:len(nodePingResult)-1], false},
		{"wrong method", "\x05\x81" + nodePingResult, false},
		{"double header", hello + hello + nodePingResult, false},
		{"wrong body", strings.Replace(nodePingResult, "TCP", "UDP", 1), false},
		{"ordinary HTTP", "HTTP/1.1 200 OK\r\n\r\n" + nodePingResult, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for _, r := range []io.Reader{strings.NewReader(tt.reply), iotest.OneByteReader(strings.NewReader(tt.reply))} {
				if got := readNodePing(r); got != tt.want {
					t.Fatalf("readNodePing = %t, want %t", got, tt.want)
				}
			}
		})
	}
}
