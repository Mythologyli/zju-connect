package tcprelay

import (
	"io"
	"net"
	"time"
)

// Relay owns both connections. clientReader may include bytes buffered by HTTP hijacking.
func Relay(client, target net.Conn, clientReader io.Reader) {
	defer client.Close()
	defer target.Close()
	done := make(chan bool, 2)
	copyDirection := func(dst net.Conn, src io.Reader) {
		_, err := io.Copy(dst, src)
		writer, ok := dst.(interface{ CloseWrite() error })
		done <- err == nil && ok && writer.CloseWrite() == nil
	}
	go copyDirection(target, clientReader)
	go copyDirection(client, target)
	if <-done {
		// Allow a response after FIN, bounding the remaining reads and writes.
		deadline := time.Now().Add(50 * time.Second)
		if client.SetDeadline(deadline) != nil || target.SetDeadline(deadline) != nil {
			client.Close()
			target.Close()
		}
	} else {
		client.Close()
		target.Close()
	}
	<-done
}
