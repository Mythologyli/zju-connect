package atrust

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/client/atrust/auth"
	"github.com/mythologyli/zju-connect/internal/ipresource"
	"github.com/mythologyli/zju-connect/log"
	"github.com/mythologyli/zju-connect/resolve"
)

type tcpTunnelConn struct {
	tlsConn        net.Conn
	reader         *bufio.Reader
	readMu         sync.Mutex
	writeMu        sync.Mutex
	frameRemaining int
	reuse          bool
	raw            bool

	readFIN        bool
	writeFIN       bool
	closed         atomic.Bool
	handleMu       sync.Mutex
	stopOnClose    func() bool
	closeWriteOnce sync.Once
	closeWriteErr  error
}

const tcpTunnelHandshakeTimeout = 18 * time.Second

func tcpTunnelHandshakeDeadline(ctx context.Context, now time.Time) time.Time {
	deadline := now.Add(tcpTunnelHandshakeTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		return ctxDeadline
	}
	return deadline
}

func readTCPProtocolResponse(reader *bufio.Reader) (string, error) {
	lengthBytes := make([]byte, 2)
	if _, err := io.ReadFull(reader, lengthBytes); err != nil {
		return "", err
	}
	data := make([]byte, binary.BigEndian.Uint16(lengthBytes))
	if _, err := io.ReadFull(reader, data); err != nil {
		return "", err
	}
	return string(data), nil
}

type tcpTunnelAuthResponse struct {
	Code    int64  `json:"code"`
	Message string `json:"message"`
}

type tcpTunnelProcess struct {
	Name             string `json:"name"`
	DigitalSignature string `json:"digital_signature"`
	Platform         string `json:"platform"`
	Fingerprint      string `json:"fingerprint"`
	Description      string `json:"description"`
	Path             string `json:"path"`
	Version          string `json:"version"`
	SecurityEnv      string `json:"security_env"`
}

type tcpTunnelAuthRequest struct {
	SID           string `json:"sid"`
	AppID         string `json:"appId"`
	URL           string `json:"url"`
	DeviceID      string `json:"deviceId"`
	ConnectionID  string `json:"connectionId"`
	ProcHash      string `json:"procHash"`
	UserName      string `json:"userName"`
	RCAppliedInfo int    `json:"rcAppliedInfo"`
	Lang          string `json:"lang"`
	DestAddr      string `json:"destAddr"`
	DestIP        string `json:"destIP,omitempty"`
	Env           struct {
		Application struct {
			Runtime struct {
				Process        tcpTunnelProcess `json:"process"`
				ProcessTrusted string           `json:"process_trusted"`
			} `json:"runtime"`
		} `json:"application"`
	} `json:"env"`
	XRequestSig string `json:"xRequestSig"`
}

func marshalTCPTunnelAuthRequest(request tcpTunnelAuthRequest, signKey []byte) ([]byte, error) {
	unsigned, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal tcp tunnel auth request: %w", err)
	}
	request.XRequestSig = calcXRequestSig(signKey, unsigned)
	signed, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal signed tcp tunnel auth request: %w", err)
	}
	return signed, nil
}

func encodeTCPTunnelAuthLength(length int) ([2]byte, error) {
	var encoded [2]byte
	if length > 0xFFFF {
		return encoded, fmt.Errorf("tcp tunnel auth request too large: %d bytes", length)
	}
	binary.BigEndian.PutUint16(encoded[:], uint16(length))
	return encoded, nil
}

func writeTCPTunnelHandshakeMessage(writer io.Writer, data []byte) error {
	n, err := writer.Write(data)
	if err != nil {
		return err
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	return nil
}

func writeTCPTunnelInitialMessages(writer io.Writer, initMsg, destMsg []byte) error {
	message := make([]byte, 0, len(initMsg)+len(destMsg))
	message = append(message, initMsg...)
	message = append(message, destMsg...)
	if err := writeTCPTunnelHandshakeMessage(writer, message); err != nil {
		return fmt.Errorf("failed to send tcp tunnel handshake: %w", err)
	}
	return nil
}

func encodeTCPTunnelDestination(host string, port int, zeroRTT bool) ([]byte, error) {
	rsv := byte(0)
	if zeroRTT {
		rsv = 1
	}
	msg := []byte{0x05, 0x01, rsv}
	if ip := net.ParseIP(host); ip != nil {
		if ipv4 := ip.To4(); ipv4 != nil {
			msg = append(msg, 0x01)
			msg = append(msg, ipv4...)
		} else {
			msg = append(msg, 0x04)
			msg = append(msg, ip.To16()...)
		}
	} else {
		msg = append(msg, 0x03, byte(len(host)))
		msg = append(msg, host...)
	}
	return binary.BigEndian.AppendUint16(msg, uint16(port)), nil
}

func parseTCPTunnelAuthResponse(data string) error {
	var response tcpTunnelAuthResponse
	if err := json.Unmarshal([]byte(data), &response); err != nil {
		return fmt.Errorf("failed to parse tcp tunnel auth response: %w", err)
	}
	if response.Code != 0 {
		if response.Code == 10000004 {
			return fmt.Errorf("TCP tunnel auth (code %d): %w", response.Code, os.ErrPermission)
		}
		if response.Code == 75500002 {
			return fmt.Errorf("TCP tunnel auth (code %d): %s: %w", response.Code, response.Message, auth.ErrSessionInvalid)
		}
		return fmt.Errorf("tcp tunnel authentication failed (code %d): %s", response.Code, response.Message)
	}
	return nil
}

func readSOCKS5ConnectReply(reader *bufio.Reader) (status byte, reuse bool, err error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(reader, header); err != nil {
		return 0, false, fmt.Errorf("failed to read tcp tunnel connect reply: %w", err)
	}
	if header[0] != 0x05 {
		return 0, false, fmt.Errorf("unexpected tcp tunnel connect version: 0x%02X", header[0])
	}
	if header[1] != 0x00 {
		return header[1], false, nil
	}
	var addressLength int
	switch header[3] {
	case 0x01:
		addressLength = net.IPv4len
	case 0x04:
		addressLength = net.IPv6len
	default:
		return 0, false, fmt.Errorf("unexpected tcp tunnel bind address type: 0x%02X", header[3])
	}
	if _, err := io.CopyN(io.Discard, reader, int64(addressLength+2)); err != nil {
		return 0, false, fmt.Errorf("failed to read tcp tunnel bind address: %w", err)
	}
	return 0, header[2] == 0x01, nil
}

func waitForTCPConnect(ctx context.Context, conn net.Conn, reader *bufio.Reader) (err error) {
	_, err = waitForTCPConnectReply(ctx, conn, reader)
	return err
}

func waitForTCPConnectReply(ctx context.Context, conn net.Conn, reader *bufio.Reader) (reuse bool, err error) {
	deadline, _ := ctx.Deadline()
	err = withHandshakeDeadline(ctx, conn, deadline, func() error {
		var readErr error
		reuse, readErr = readTCPConnectReply(reader)
		return readErr
	})
	return reuse, err
}

func readTCPConnectReply(reader *bufio.Reader) (bool, error) {
	serverHello := make([]byte, 2)
	if _, err := io.ReadFull(reader, serverHello); err != nil {
		return false, fmt.Errorf("failed to read tcp tunnel server hello: %w", err)
	}
	if log.DebugEnabled() {
		log.DebugPrintf("Received server hello: %02X %02X", serverHello[0], serverHello[1])
	}
	if serverHello[0] != 0x05 || serverHello[1] != 0x81 {
		return false, fmt.Errorf("unexpected tcp tunnel server hello: %02X %02X", serverHello[0], serverHello[1])
	}

	authHeader := make([]byte, 2)
	if _, err := io.ReadFull(reader, authHeader); err != nil {
		return false, fmt.Errorf("failed to read tcp tunnel auth response: %w", err)
	}
	if authHeader[0] != 0x53 || authHeader[1] != 0x00 {
		return false, fmt.Errorf("unexpected tcp tunnel auth response: %02X %02X", authHeader[0], authHeader[1])
	}
	response, err := readTCPProtocolResponse(reader)
	if err != nil {
		return false, fmt.Errorf("failed to read tcp tunnel protocol response: %w", err)
	}
	log.DebugPrint("Received protocol response:")

	if err := parseTCPTunnelAuthResponse(response); err != nil {
		return false, err
	}

	status, reuse, err := readSOCKS5ConnectReply(reader)
	if err != nil {
		return false, err
	}
	if log.DebugEnabled() {
		log.DebugPrintf("Received TCP connect status: 0x%02X", status)
	}

	switch status {
	case 0x00:
		return reuse, nil
	case 0x01:
		return false, fmt.Errorf("tcp tunnel server failure")
	case 0x02:
		return false, fmt.Errorf("tcp tunnel connection not allowed")
	case 0x03:
		return false, fmt.Errorf("network is unreachable")
	case 0x04:
		return false, fmt.Errorf("host is unreachable")
	case 0x05:
		return false, fmt.Errorf("connection refused")
	case 0x06:
		return false, fmt.Errorf("tcp tunnel TTL expired")
	case 0x07:
		return false, fmt.Errorf("tcp tunnel command not supported")
	case 0x08:
		return false, fmt.Errorf("tcp tunnel address type not supported")
	default:
		return false, fmt.Errorf("tcp tunnel connect failed with status 0x%02X", status)
	}
}

func (c *tcpTunnelConn) Read(b []byte) (out int, readErr error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if c.readFIN {
		return 0, io.EOF
	}

	if len(b) == 0 {
		return 0, nil
	}
	if c.raw {
		n, err := c.reader.Read(b)
		if n > 0 {
			log.DebugPrintf("TCP tunnel received %d raw bytes", n)
			log.DebugDumpHex(b[:n])
		}
		if err != nil {
			log.DebugPrintf("TCP tunnel raw read ended after %d bytes: %v", n, err)
		}
		return n, err
	}
	for c.frameRemaining == 0 {
		header, err := c.reader.Peek(4)
		if err != nil {
			if err == io.EOF && c.reader.Buffered() > 0 {
				return 0, io.ErrUnexpectedEOF
			}
			return 0, err
		}
		kind, flags := header[0], header[1]
		length := int(binary.BigEndian.Uint16(header[2:]))
		if kind != 0x01 || (flags != 0 && flags != 1) {
			return 0, fmt.Errorf("unexpected TCP tunnel data frame header: % x", header)
		}
		_, _ = c.reader.Discard(4)
		if flags == 1 {
			c.readFIN = true

			return 0, io.EOF
		}
		c.frameRemaining = length
	}
	n, err := c.reader.Read(b[:min(len(b), c.frameRemaining)])
	c.frameRemaining -= n
	if err == io.EOF && c.frameRemaining > 0 {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

func (c *tcpTunnelConn) Write(b []byte) (out int, writeErr error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() || c.writeFIN {
		return 0, net.ErrClosed
	}

	if len(b) == 0 {
		return 0, nil
	}
	if c.raw {
		n, err := c.tlsConn.Write(b)
		if n > 0 {
			log.DebugPrintf("TCP tunnel sent %d raw bytes", n)
			log.DebugDumpHex(b[:n])
		}
		if err != nil {
			log.DebugPrintf("TCP tunnel raw write failed after %d bytes: %v", n, err)
		} else if n != len(b) {
			log.DebugPrintf("TCP tunnel raw write was short: sent %d of %d bytes", n, len(b))
		}
		return n, err
	}

	written := 0
	for written < len(b) {
		chunkSize := min(len(b)-written, 0xFFFF)
		chunk := b[written : written+chunkSize]
		frame := make([]byte, 4+chunkSize)
		frame[0] = 0x01
		binary.BigEndian.PutUint16(frame[2:4], uint16(chunkSize))
		copy(frame[4:], chunk)
		if err := writeTCPTunnelHandshakeMessage(c.tlsConn, frame); err != nil {
			log.DebugPrintf("TCP tunnel write failed after %d bytes: %v", written, err)
			return written, err
		}
		written += chunkSize
	}
	log.DebugPrintf("TCP tunnel sent %d bytes", written)
	log.DebugDumpHex(b)
	return written, nil
}

func (c *tcpTunnelConn) Close() error {
	c.handleMu.Lock()
	defer c.handleMu.Unlock()
	if c.closed.Swap(true) {
		return nil
	}
	if c.stopOnClose != nil {
		c.stopOnClose()
	}
	if !c.writeMu.TryLock() {
		return c.tlsConn.Close()
	}
	if c.reuse && !c.writeFIN {
		// A full Close must also finish when its peer stops reading.
		_ = c.tlsConn.SetWriteDeadline(time.Now().Add(time.Second))
	}
	c.finishWrite()
	c.writeMu.Unlock()
	err := c.tlsConn.Close()
	if c.closeWriteErr != nil {
		return c.closeWriteErr
	}
	return err
}

func (c *tcpTunnelConn) CloseRead() error {
	c.handleMu.Lock()
	defer c.handleMu.Unlock()
	if c.closed.Load() {
		return net.ErrClosed
	}

	if conn, ok := c.tlsConn.(interface{ CloseRead() error }); ok {
		return conn.CloseRead()
	}
	return nil
}

func (c *tcpTunnelConn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() {
		return net.ErrClosed
	}
	c.finishWrite()
	return c.closeWriteErr
}
func (c *tcpTunnelConn) finishWrite() {
	c.closeWriteOnce.Do(func() {
		c.writeFIN = true
		if c.reuse {
			c.closeWriteErr = writeTCPTunnelHandshakeMessage(c.tlsConn, []byte{0x01, 0x01, 0x00, 0x00})
			return
		}
		if conn, ok := c.tlsConn.(interface{ CloseWrite() error }); ok {
			c.closeWriteErr = conn.CloseWrite()
		}
	})
}

func (c *tcpTunnelConn) LocalAddr() net.Addr {
	return c.tlsConn.LocalAddr()
}

func (c *tcpTunnelConn) RemoteAddr() net.Addr {
	return c.tlsConn.RemoteAddr()
}

func (c *tcpTunnelConn) SetDeadline(t time.Time) error {
	c.handleMu.Lock()
	defer c.handleMu.Unlock()
	if c.closed.Load() {
		return net.ErrClosed
	}
	return c.tlsConn.SetDeadline(t)
}

func (c *tcpTunnelConn) SetReadDeadline(t time.Time) error {
	c.handleMu.Lock()
	defer c.handleMu.Unlock()
	if c.closed.Load() {
		return net.ErrClosed
	}
	return c.tlsConn.SetReadDeadline(t)
}

func (c *tcpTunnelConn) SetWriteDeadline(t time.Time) error {
	c.handleMu.Lock()
	defer c.handleMu.Unlock()
	if c.closed.Load() {
		return net.ErrClosed
	}
	return c.tlsConn.SetWriteDeadline(t)
}

func randUint64() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return fmt.Sprint(binary.BigEndian.Uint64(b[:]))
}

func calcXRequestSig(key []byte, data []byte) string {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	sum := h.Sum(nil)
	return strings.ToUpper(hex.EncodeToString(sum))
}

func matchTCPIPResource(index *ipresource.Index, addr *net.TCPAddr, ignoreTCPPrefL3 bool) (client.IPResource, bool) {
	if resource, ok := index.MatchLastWhere(addr.IP, "tcp", addr.Port, func(resource client.IPResource) bool {
		return !resource.EnableTCPPrefL3
	}); ok {
		return resource, true
	}
	if ignoreTCPPrefL3 {
		return index.MatchLast(addr.IP, "tcp", addr.Port)
	}
	return client.IPResource{}, false
}

func tcpTunnelAuthDestinations(realDstHost string, port int, domain string, addrPretend bool) (destAddr, destIP string) {
	destAddr = net.JoinHostPort(realDstHost, strconv.Itoa(port))
	if !addrPretend && domain != "" {
		destAddr = net.JoinHostPort(domain, strconv.Itoa(port))
		destIP = realDstHost
	}
	return destAddr, destIP
}

func tcpTunnelRealDstHost(addr *net.TCPAddr, domain string, addrPretend bool) string {
	if addrPretend && domain != "" {
		return domain
	}
	return addr.IP.String()
}

func (c *Client) tcpResource(ctx context.Context, addr *net.TCPAddr) (string, string, string, bool, error) {
	appID := ""
	nodeGroupID := ""
	domain := ""
	addrPretend := true
	ignoreTCPPrefL3 := resolve.IgnoreTCPPrefL3(ctx)
	resource, hasDomain := ctx.Value(resolve.ContextKeyDomainResource).(client.DomainResource)
	domain, _ = ctx.Value(resolve.ContextKeyResolveHost).(string)
	c.BestNodesRWMutex.RLock()
	currentDomains, currentIPs := c.domainIndex, c.resourceIndex
	c.BestNodesRWMutex.RUnlock()
	// The caller may supply just a hostname or an unselected set of rules.
	// Resolve the app from the live policy before falling back to its IP.
	if currentDomains != nil && (domain != "" || hasDomain) {
		_, rules, _ := currentDomains.Match(domain)
		if client.DomainResourceExcluded(rules, "tcp", addr.Port) {
			return "", "", "", false, client.ErrResourceNotFound
		}
		resource, hasDomain = client.MatchDomainResourceWhere(rules, "tcp", addr.Port, func(r client.DomainResource) bool { return !r.EnableTCPPrefL3 })
		if !hasDomain {
			resource, hasDomain = client.MatchDomainResource(rules, "tcp", addr.Port)
		}
	}
	if hasDomain {
		if resource.EnableTCPPrefL3 && !ignoreTCPPrefL3 {
			return "", "", "", false, fmt.Errorf("host:%s port:%d prefers L3 tunnel: %w", addr.IP, addr.Port, client.ErrResourceNotFound)
		}
		appID = resource.AppID
		nodeGroupID = resource.NodeGroupID

		addrPretend = resource.AddrPretend
	}
	if appID == "" {
		resource, ok := matchTCPIPResource(currentIPs, addr, ignoreTCPPrefL3)
		if ok {
			appID = resource.AppID
			nodeGroupID = resource.NodeGroupID
			domain = ""
		}
	}
	if appID == "" {
		return "", "", "", false, fmt.Errorf("host:%s port:%d is not resource: %w", addr.IP, addr.Port, client.ErrResourceNotFound)
	}
	return appID, nodeGroupID, domain, addrPretend, nil
}

func (c *Client) tcpSession() (string, uint64, error) {
	c.sessionMu.RLock()
	defer c.sessionMu.RUnlock()
	return c.SID, c.tcpSessionRevision, c.sessionErr
}

type tcpTransportKey struct {
	sessionRevision  uint64
	sid, node, group string
	revision         uint64
}

func (c *Client) validTCPTransport(key tcpTransportKey) bool {
	if c.lifecycleCtx != nil && c.lifecycleCtx.Err() != nil {
		return false
	}
	sid, sessionRevision, err := c.tcpSession()
	if err != nil || sid != key.sid || sessionRevision != key.sessionRevision {
		return false
	}
	c.BestNodesRWMutex.RLock()
	defer c.BestNodesRWMutex.RUnlock()
	node := c.BestNodes[key.group]
	if node == "" {
		node = c.BestNodes[c.MajorNodeGroup]
	}
	return node == key.node && key.revision == c.nodeRevision
}

func (c *Client) DialTCP(ctx context.Context, addr *net.TCPAddr) (net.Conn, error) {
	return c.dialTCP(ctx, addr, func(ctx context.Context, node string) (net.Conn, error) {
		return dialTLSContext(ctx, c.underlayDialer, "tcp", node, tunnelTLSConfig(c.tlsKeyLogWriter))
	})
}

func (c *Client) dialTCP(ctx context.Context, addr *net.TCPAddr, dial func(context.Context, string) (net.Conn, error)) (net.Conn, error) {
	sid, sessionRevision, err := c.tcpSession()
	if err != nil {
		return nil, err
	}
	if c.lifecycleCtx != nil {
		if c.lifecycleCtx.Err() != nil {
			return nil, net.ErrClosed
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(c.lifecycleCtx, cancel)
		defer stop()
	}
	appID, nodeGroupID, domain, addrPretend, err := c.tcpResource(ctx, addr)
	if err != nil {
		return nil, err
	}
	c.BestNodesRWMutex.RLock()
	nodeAddr := c.BestNodes[nodeGroupID]
	if nodeAddr == "" {
		nodeAddr = c.BestNodes[c.MajorNodeGroup]
	}
	revision := c.nodeRevision
	c.BestNodesRWMutex.RUnlock()
	if nodeAddr == "" {
		return nil, fmt.Errorf("no available aTrust node for group %q", nodeGroupID)
	}
	key := tcpTransportKey{sessionRevision: sessionRevision, sid: sid, node: nodeAddr, group: nodeGroupID, revision: revision}
	realDstHost := tcpTunnelRealDstHost(addr, domain, addrPretend)
	destAddr, destIP := tcpTunnelAuthDestinations(realDstHost, addr.Port, domain, addrPretend)

	procName := "google-chrome-stable"
	procPath := "/usr/bin/google-chrome-stable"
	if addr.Port == 22 {
		procName = "ssh"
		procPath = "/usr/bin/ssh"
	}
	procHash := fmt.Sprintf("%X", sha256.Sum256([]byte(procPath)))

	signKeyBytes, err := hex.DecodeString(c.SignKey)
	if err != nil {
		return nil, fmt.Errorf("invalid sign key: %w", err)
	}
	authRequest := tcpTunnelAuthRequest{
		SID:          sid,
		AppID:        appID,
		URL:          "tcp://" + destAddr,
		DeviceID:     c.DeviceID,
		ConnectionID: c.ConnectionID,
		ProcHash:     procHash,
		UserName:     c.Username,
		Lang:         "en-US",
		DestAddr:     destAddr,
		DestIP:       destIP,
		XRequestSig:  "",
	}
	authRequest.Env.Application.Runtime.Process = tcpTunnelProcess{
		Name:             procName,
		DigitalSignature: "TrustAppClosed",
		Platform:         "Linux",
		Fingerprint:      procHash,
		Description:      "TrustAppClosed",
		Path:             procPath,
		Version:          "TrustAppClosed",
		SecurityEnv:      "normal",
	}
	authRequest.Env.Application.Runtime.ProcessTrusted = "TRUSTED"
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	msgBytes, err := marshalTCPTunnelAuthRequest(authRequest, signKeyBytes)
	if err != nil {
		return nil, err
	}
	lenBytes, err := encodeTCPTunnelAuthLength(len(msgBytes))
	if err != nil {
		return nil, err
	}
	initHeader := []byte{0x05, 0x01, 0x81, 0x53, 0x03}
	initMsg := append(initHeader, lenBytes[:]...)
	initMsg = append(initMsg, msgBytes...)
	destMsg, err := encodeTCPTunnelDestination(realDstHost, addr.Port, c.tcpTunnelZeroRTT)
	if err != nil {
		return nil, err
	}

	conn, err := dial(ctx, nodeAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to aTrust server: %w", err)
	}
	tunnelConn := &tcpTunnelConn{
		tlsConn: conn,
		reader:  bufio.NewReader(conn),
		raw:     !c.tcpTunnelZeroRTT,
	}
	err = withHandshakeDeadline(ctx, conn, tcpTunnelHandshakeDeadline(ctx, time.Now()), func() error {
		if !c.validTCPTransport(key) {
			return net.ErrClosed
		}
		currentApp, currentGroup, currentDomain, currentPretend, err := c.tcpResource(ctx, addr)
		if err != nil {
			return err
		}
		if currentApp != appID || currentGroup != nodeGroupID || currentDomain != domain || currentPretend != addrPretend {
			return client.ErrResourceNotFound
		}
		if err := writeTCPTunnelInitialMessages(conn, initMsg, destMsg); err != nil {
			return err
		}

		log.DebugDumpHex(destMsg)
		reuse, err := readTCPConnectReply(tunnelConn.reader)
		tunnelConn.reuse = c.tcpTunnelZeroRTT && reuse
		return err
	})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	host, _ := ctx.Value(resolve.ContextKeyResolveHost).(string)
	binding := tcpBinding{
		addr: net.TCPAddr{IP: append(net.IP(nil), addr.IP...), Port: addr.Port, Zone: addr.Zone},
		host: host, ignoreL3: resolve.IgnoreTCPPrefL3(ctx),
		app: appID, group: nodeGroupID, domain: domain, pretend: addrPretend,
	}
	if !c.trackTCP(tunnelConn, key, binding) {
		_ = conn.Close()
		return nil, net.ErrClosed
	}
	return tunnelConn, nil
}

// Keep only routing inputs. A dial context may be canceled as soon as Dial returns.
type tcpBinding struct {
	addr                     net.TCPAddr
	host, app, group, domain string
	ignoreL3, pretend        bool
}

func (b tcpBinding) allowed(c *Client) bool {
	ctx := context.Background()
	if b.host != "" {
		ctx = context.WithValue(ctx, resolve.ContextKeyResolveHost, b.host)
	}
	if b.ignoreL3 {
		ctx = resolve.WithIgnoreTCPPrefL3(ctx)
	}
	app, group, domain, pretend, err := c.tcpResource(ctx, &b.addr)
	return err == nil && app == b.app && group == b.group && domain == b.domain && pretend == b.pretend
}

func (c *Client) trackTCP(conn *tcpTunnelConn, key tcpTransportKey, b tcpBinding) bool {
	// Serialize registration with the sweep after snapshot publication.
	c.activeTCPMu.Lock()
	defer c.activeTCPMu.Unlock()
	if !c.validTCPTransport(key) {
		return false
	}
	if c.activeTCP == nil {
		c.activeTCP = make(map[*tcpTunnelConn]tcpBinding)
	}
	c.activeTCP[conn] = b
	var stop func() bool
	if c.lifecycleCtx != nil {
		stop = context.AfterFunc(c.lifecycleCtx, func() { _ = conn.tlsConn.Close() })
	}
	conn.stopOnClose = func() bool {
		c.activeTCPMu.Lock()
		delete(c.activeTCP, conn)
		c.activeTCPMu.Unlock()
		return stop != nil && stop()
	}
	return true
}

func (c *Client) revokeStaleTCP() {
	var revoked []*tcpTunnelConn
	c.activeTCPMu.Lock()
	for conn, b := range c.activeTCP {
		if !b.allowed(c) {
			delete(c.activeTCP, conn)
			revoked = append(revoked, conn)
		}
	}
	c.activeTCPMu.Unlock()
	// Interrupt pending reads and writes without sending more application data.
	for _, conn := range revoked {
		_ = conn.tlsConn.SetDeadline(time.Now())
		_ = conn.tlsConn.Close()
	}
}
