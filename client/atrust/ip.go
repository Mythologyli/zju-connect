package atrust

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/mythologyli/zju-connect/client/atrust/auth"
	"github.com/mythologyli/zju-connect/log"
)

func parseIPAuthResponse(data []byte) error {
	var response authResponseSID
	if err := json.Unmarshal(data, &response); err != nil {
		return fmt.Errorf("failed to parse IP tunnel auth response: %w", err)
	}
	if response.Code != 0 {
		if response.Code == 10000004 {
			return fmt.Errorf("IP tunnel auth (code %d): %s: %w", response.Code, response.Message, os.ErrPermission)
		}
		if response.Code == 75500002 {
			return fmt.Errorf("IP tunnel auth (code %d): %s: %w", response.Code, response.Message, auth.ErrSessionInvalid)
		}
		return fmt.Errorf("IP tunnel authentication failed (code %d): %s", response.Code, response.Message)
	}
	return nil
}

func parseIPv4VIPResponse(data []byte) (net.IP, error) {
	if len(data) != 6 {
		return nil, fmt.Errorf("unexpected IPv4 VIP response length: %d", len(data))
	}
	if data[1] != 0x01 {
		return nil, fmt.Errorf("unexpected IPv4 VIP response: %x", data)
	}
	return net.IPv4(data[2], data[3], data[4], data[5]), nil
}

func readIPTunnelResponses(reader io.Reader) ([]net.IP, error) {
	method := make([]byte, 2)
	if _, err := io.ReadFull(reader, method); err != nil {
		return nil, err
	}
	if method[0] != 0x05 || method[1] != 0xD0 {
		return nil, fmt.Errorf("unexpected IP tunnel auth method response: %x", method)
	}

	authHeader := make([]byte, 4)
	if _, err := io.ReadFull(reader, authHeader); err != nil {
		return nil, err
	}
	if authHeader[0] != 0x53 {
		return nil, fmt.Errorf("unexpected IP tunnel auth response version: 0x%02x", authHeader[0])
	}
	authLength := int(binary.BigEndian.Uint16(authHeader[2:4]))
	authPayload := make([]byte, authLength)
	if _, err := io.ReadFull(reader, authPayload); err != nil {
		return nil, err
	}
	if authHeader[1] != 0 {
		if err := parseIPAuthResponse(authPayload); errors.Is(err, auth.ErrSessionInvalid) || errors.Is(err, os.ErrPermission) {
			return nil, fmt.Errorf("IP tunnel authentication status %d: %w", authHeader[1], err)
		}
		return nil, fmt.Errorf("IP tunnel authentication status %d", authHeader[1])
	}
	if err := parseIPAuthResponse(authPayload); err != nil {
		return nil, err
	}

	vipHeader := make([]byte, 4)
	if _, err := io.ReadFull(reader, vipHeader); err != nil {
		return nil, err
	}
	vipLength, err := parseInitialVIPHeader(vipHeader)
	if err != nil {
		return nil, err
	}
	vipData := make([]byte, vipLength)
	if _, err := io.ReadFull(reader, vipData); err != nil {
		return nil, err
	}
	ips := parseVirtualIPData(vipData)
	if len(ips) == 0 {
		return nil, fmt.Errorf("unsupported initial VIP length %d", len(vipData))
	}
	return ips, nil
}

func (c *Client) getIP(parent context.Context) error {
	addr := c.BestNodes[c.MajorNodeGroup]
	if addr == "" {
		for _, node := range c.BestNodes {
			if node != "" && (addr == "" || node < addr) {
				addr = node
			}
		}
	}
	if addr == "" {
		return fmt.Errorf("no reachable node for ip request")
	}

	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	conn, err := dialTLSContext(ctx, c.underlayDialer, "tcp", addr, tunnelTLSConfig(c.tlsKeyLogWriter))
	if err != nil {
		return err
	}
	defer func(conn *tls.Conn) {
		_ = conn.Close()
	}(conn)

	sid, err := c.sessionSID()
	if err != nil {
		return err
	}
	authPayload, err := json.Marshal(authRequestSID{Sid: sid})
	if err != nil {
		return fmt.Errorf("failed to marshal IP tunnel auth request: %w", err)
	}
	msg := wrapAuthReqData(authPayload, c.initialAddressType(6))
	var ips []net.IP
	deadline, _ := ctx.Deadline()
	err = withHandshakeDeadline(ctx, conn, deadline, func() error {
		if _, err := conn.Write(msg); err != nil {
			return err
		}
		var err error
		ips, err = readIPTunnelResponses(conn)
		return err
	})
	if err != nil {
		return err
	}
	for _, ip := range ips {
		if ip.To4() != nil {
			c.setIP(ip)
		} else if err := c.updateIPv6(ip, true); err != nil {
			return err
		}
		log.Printf("Received IP: %s", ip)
	}
	return nil
}
