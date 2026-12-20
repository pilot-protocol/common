// SPDX-License-Identifier: AGPL-3.0-or-later

package driver

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pilot-protocol/common/ipcutil"
	"github.com/pilot-protocol/common/protocol"
)

// IPC commands (must match daemon/ipc.go)
const (
	cmdBind              byte = 0x01
	cmdBindOK            byte = 0x02
	cmdDial              byte = 0x03
	cmdDialOK            byte = 0x04
	cmdAccept            byte = 0x05
	cmdSend              byte = 0x06
	cmdRecv              byte = 0x07
	cmdClose             byte = 0x08
	cmdCloseOK           byte = 0x09
	cmdError             byte = 0x0A
	cmdSendTo            byte = 0x0B
	cmdRecvFrom          byte = 0x0C
	cmdInfo              byte = 0x0D
	cmdInfoOK            byte = 0x0E
	cmdHandshake         byte = 0x0F
	cmdHandshakeOK       byte = 0x10
	cmdResolveHostname   byte = 0x11
	cmdResolveHostnameOK byte = 0x12
	cmdSetHostname       byte = 0x13
	cmdSetHostnameOK     byte = 0x14
	cmdSetVisibility     byte = 0x15
	cmdSetVisibilityOK   byte = 0x16
	cmdDeregister        byte = 0x17
	cmdDeregisterOK      byte = 0x18
	cmdSetTags           byte = 0x19
	cmdSetTagsOK         byte = 0x1A
	cmdSetWebhook        byte = 0x1B
	cmdSetWebhookOK      byte = 0x1C
	cmdNetwork           byte = 0x1F
	cmdNetworkOK         byte = 0x20
	cmdHealth            byte = 0x21
	cmdHealthOK          byte = 0x22
	cmdManaged           byte = 0x23
	cmdManagedOK         byte = 0x24
	cmdRotateKey         byte = 0x25
	cmdRotateKeyOK       byte = 0x26
	cmdBroadcast         byte = 0x29
	cmdBroadcastOK       byte = 0x2A
	// cmdPreferDirect asks the daemon to drop the existing tunnel to a
	// peer (and any cached endpoint / sticky relay flag) and re-resolve
	// + redial fresh — preferring a direct UDP path. Useful when a peer
	// got stuck on the beacon relay after an unlucky punch and stream
	// traffic (send-file) is failing while small messages (ping) work.
	cmdPreferDirect   byte = 0x2D
	cmdPreferDirectOK byte = 0x2E
	// cmdSubmitBadge attaches a verified-address badge to this node. The
	// daemon adds a signature by the current key proving ownership before
	// forwarding to the registry. cmdEnrollRecovery records the node's
	// opaque recovery commitment the same way. Both are optional features:
	// older daemons without these handlers reply cmdError.
	cmdSubmitBadge      byte = 0x2F
	cmdSubmitBadgeOK    byte = 0x30
	cmdEnrollRecovery   byte = 0x31
	cmdEnrollRecoveryOK byte = 0x32
	// cmdSignEnvelope asks the daemon to sign a request-signature envelope
	// (common/reqsig) naming its OWN address; cmdVerifyEnvelope checks a
	// peer-produced envelope + signature against the peer's registered key.
	// The daemon never signs caller-supplied raw strings — it constructs
	// the envelope itself from the audience + body hash. Older daemons
	// without these handlers reply cmdError.
	cmdSignEnvelope     byte = 0x33
	cmdSignEnvelopeOK   byte = 0x34
	cmdVerifyEnvelope   byte = 0x35
	cmdVerifyEnvelopeOK byte = 0x36
	// 0x37/0x38 are the daemon's CmdUnbind/CmdUnbindOK.
	//
	// cmdSendToConfirm is cmdSendTo with a reply: cmdSendToOK once the
	// daemon has handed the datagram to its tunnel, cmdError when it could
	// not send it. Daemons that support it list "dgram_confirm" in the info
	// reply's features; older daemons reply cmdError "unknown command".
	cmdSendToConfirm byte = 0x39
	cmdSendToOK      byte = 0x3A
)

// Network sub-commands (must match daemon SubNetwork* constants)
const (
	subNetworkList          byte = 0x01
	subNetworkJoin          byte = 0x02
	subNetworkLeave         byte = 0x03
	subNetworkMembers       byte = 0x04
	subNetworkInvite        byte = 0x05
	subNetworkPollInvites   byte = 0x06
	subNetworkRespondInvite byte = 0x07
)

// Managed sub-commands (must match daemon SubManaged* constants)
const (
	subManagedStatus     byte = 0x02
	subManagedCycle      byte = 0x04
	subManagedPolicy     byte = 0x05
	subManagedMemberTags byte = 0x06
	subManagedReconcile  byte = 0x07
)

// ipcEnvelopeHeaderSize matches daemon.IPCEnvelopeHeaderSize: 1 byte cmd.
const ipcEnvelopeHeaderSize = 1

// Datagram represents a received unreliable datagram.
type Datagram struct {
	SrcAddr protocol.Addr
	SrcPort uint16
	DstPort uint16
	Data    []byte
}

// pendingResponse carries the response to a sendAndWait waiter — either
// the cmd-OK payload (ok=true) or the error text from cmdError.
type pendingResponse struct {
	cmd     byte
	payload []byte
}

// ipcWaiter is the per-request reply slot. A waiter is identified by its
// pointer identity (abandonWaiter clears the active slot only if it is still
// this exact waiter), so a late reply for an abandoned request is dropped
// rather than delivered to the next caller. expect is the cmd this request
// awaits; deliverReply only accepts a frame whose cmd is expect or cmdError,
// dropping anything else (e.g. a stale reply for a prior request that arrives
// WHILE this one is in flight) and leaving the waiter armed. ch has capacity
// 1 so readLoop never blocks delivering a reply.
type ipcWaiter struct {
	expect byte
	ch     chan *pendingResponse
}

type ipcClient struct {
	conn net.Conn

	// writeMu serializes frame writes so concurrent goroutines don't
	// interleave bytes on the wire. Held only for the write itself.
	writeMu sync.Mutex

	// waitSem is a channel-based semaphore (capacity 1) that ensures at
	// most one request/reply pair is in-flight at a time. Using a channel
	// instead of sync.Mutex lets goroutines waiting for the semaphore be
	// woken on doneCh close, preventing a deadlock when the daemon closes
	// while many goroutines are queued behind a slow sendAndWait.
	waitSem chan struct{} // capacity 1

	// confirmSem (capacity 1) is held by a confirmed send from before its
	// request is written until its answer has arrived or the connection is
	// gone, with no time limit: a confirmed send that timed out keeps the
	// next one waiting until its late answer has gone by (see
	// sendConfirmAndWait). Taken before waitSem.
	confirmSem chan struct{}

	// waiterMu guards the active-waiter slot. The IPC wire protocol has no
	// request IDs and the daemon dispatches requests concurrently, so a
	// reply that arrives AFTER its request timed out (or was abandoned)
	// must NOT be handed to the next caller — doing so mis-correlates a
	// stale reply with an unrelated request (wrong conn_id / result).
	//
	// We mitigate this client-side: every sendAndWait registers a private
	// reply channel as the active waiter. readLoop delivers a reply only to
	// the CURRENTLY active waiter (and only when the cmd matches). When a
	// request times out or is abandoned it clears the active slot, so a
	// late reply finds no matching waiter and is dropped.
	//
	// TODO(PILOT): cross-process ordering correctness ultimately requires
	// daemon-side request IDs echoed in every reply envelope. That is a
	// coordinated wire-protocol change (daemon + version bump) and is
	// deliberately NOT done here; this slot scheme is the client-side
	// mitigation that keeps a late reply from being mis-delivered.
	waiterMu     sync.Mutex
	activeWaiter *ipcWaiter // current in-flight waiter, nil when idle
	// confirmWaiter is the confirmed send (cmdSendToConfirm) whose answer is
	// outstanding, nil when none is. Its answer is recognised by its content
	// (isConfirmAnswer) and only ever delivered here, so it cannot be taken
	// as some other request's reply, nor another request's for it.
	confirmWaiter *ipcWaiter

	recvMu     sync.Mutex
	recvChs    map[uint32]chan []byte // conn_id → data channel
	pendRecv   map[uint32][][]byte    // conn_id → buffered data before recvCh registered
	pendAccept map[uint16][][]byte    // port → buffered cmdAccept payloads before acceptCh registered (post-#99 race fix)

	acceptMu  sync.Mutex
	acceptChs map[uint16]chan []byte // H12 fix: per-port accept channels

	dgCh   chan *Datagram // incoming datagrams
	doneCh chan struct{}  // closed when readLoop exits

	closeOnce sync.Once
	sentClose atomic.Bool
}

func newIPCClient(socketPath string) (*ipcClient, error) {
	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("connect to daemon: %w", err)
	}

	c := &ipcClient{
		conn:       conn,
		waitSem:    make(chan struct{}, 1),
		confirmSem: make(chan struct{}, 1),
		recvChs:    make(map[uint32]chan []byte),
		pendRecv:   make(map[uint32][][]byte),
		pendAccept: make(map[uint16][][]byte),
		acceptChs:  make(map[uint16]chan []byte),
		dgCh:       make(chan *Datagram, 256),
		doneCh:     make(chan struct{}),
	}

	go c.readLoop()
	return c, nil
}

func (c *ipcClient) close() error {
	var err error
	c.closeOnce.Do(func() {
		// CmdClose is asynchronous. Signal EOF to stop the daemon's
		// reader, but leave readLoop alive to drain any final CmdCloseOK
		// frames until the daemon closes its writer. Bound the wait in
		// case the daemon stalls servicing unrelated requests.
		if u, ok := c.conn.(*net.UnixConn); ok && c.sentClose.Load() && u.CloseWrite() == nil {
			select {
			case <-c.doneCh:
			case <-time.After(100 * time.Millisecond):
			}
		}
		err = c.conn.Close()
	})
	return err
}

// readLoop demultiplexes incoming envelopes. Wire format:
//
//	[uint32-len][uint8-cmd][payload...]
//
// Server-pushed frames (cmdRecv, cmdCloseOK, cmdRecvFrom, cmdAccept) are
// routed by cmd to their per-connection channels. cmdCloseOK is always
// a server-push (remote FIN); Driver.Disconnect uses send() not
// sendAndWait() so it never waits for cmdCloseOK.
// Known response cmds are delivered to the active sendAndWait waiter (if
// any). A reply with no active waiter — e.g. one that arrives after its
// request timed out — is dropped. Unknown cmds are silently dropped.
func (c *ipcClient) readLoop() {
	defer c.cleanup()
	for {
		msg, err := ipcutil.Read(c.conn)
		if err != nil {
			return
		}
		if len(msg) < ipcEnvelopeHeaderSize {
			continue
		}

		cmd := msg[0]
		payload := msg[ipcEnvelopeHeaderSize:]

		switch cmd {
		case cmdRecv, cmdRecvFrom, cmdAccept, cmdCloseOK:
			// Server-pushed frames: route to per-connection channels.
			c.dispatchPush(cmd, payload)
		case cmdBindOK, cmdDialOK, cmdError, cmdInfoOK, cmdHandshakeOK,
			cmdResolveHostnameOK, cmdSetHostnameOK, cmdSetVisibilityOK,
			cmdDeregisterOK, cmdSetTagsOK, cmdSetWebhookOK, cmdNetworkOK,
			cmdHealthOK, cmdManagedOK, cmdRotateKeyOK, cmdBroadcastOK,
			cmdPreferDirectOK, cmdSubmitBadgeOK, cmdEnrollRecoveryOK,
			cmdSignEnvelopeOK, cmdVerifyEnvelopeOK, cmdSendToOK:
			// Known response cmds: deliver to the active sendAndWait waiter.
			// If there is no active waiter (the request timed out / was
			// abandoned, or this is a duplicate), the reply is dropped —
			// this is the client-side mitigation that prevents a stale
			// reply from being mis-delivered to a later, unrelated request.
			c.deliverReply(&pendingResponse{cmd: cmd, payload: append([]byte(nil), payload...)})
			// default: unknown cmd — silently drop (version mismatch, test injection, etc.)
		}
	}
}

// dispatchPush routes server-pushed (reqID==0) frames to their per-cmd
// destination. CmdRecv and CmdCloseOK route by conn ID; CmdAccept by
// listener port; CmdRecvFrom into the global datagram channel.
func (c *ipcClient) dispatchPush(cmd byte, payload []byte) {
	switch cmd {
	case cmdRecv:
		if len(payload) >= 4 {
			connID := binary.BigEndian.Uint32(payload[0:4])
			data := append([]byte(nil), payload[4:]...)
			c.recvMu.Lock()
			ch, ok := c.recvChs[connID]
			if ok {
				c.recvMu.Unlock()
				// Drop the recvMu BEFORE blocking on the channel send
				// so Conn.Close() / unregisterRecvCh can take the lock
				// while readLoop is parked. Without this, a slow Conn
				// holds recvMu indirectly (through readLoop) and other
				// IPC operations stall.
				ch <- data
			} else {
				c.pendRecv[connID] = append(c.pendRecv[connID], data)
				c.recvMu.Unlock()
			}
		}
	case cmdCloseOK:
		// Server-pushed CmdCloseOK fires from recvPusher when the remote
		// FINs. Close the per-conn recv channel so blocked reads see EOF.
		if len(payload) >= 4 {
			connID := binary.BigEndian.Uint32(payload[0:4])
			c.recvMu.Lock()
			ch, ok := c.recvChs[connID]
			if ok {
				delete(c.recvChs, connID)
				close(ch)
			}
			c.recvMu.Unlock()
		}
	case cmdRecvFrom:
		if len(payload) >= protocol.AddrSize+4 {
			srcAddr := protocol.UnmarshalAddr(payload[0:protocol.AddrSize])
			srcPort := binary.BigEndian.Uint16(payload[protocol.AddrSize:])
			dstPort := binary.BigEndian.Uint16(payload[protocol.AddrSize+2:])
			data := append([]byte(nil), payload[protocol.AddrSize+4:]...)
			select {
			case c.dgCh <- &Datagram{SrcAddr: srcAddr, SrcPort: srcPort, DstPort: dstPort, Data: data}:
			default:
			}
		}
	case cmdAccept:
		if len(payload) >= 2 {
			port := binary.BigEndian.Uint16(payload[0:2])
			rest := append([]byte(nil), payload[2:]...)
			c.acceptMu.Lock()
			ch, ok := c.acceptChs[port]
			if ok {
				c.acceptMu.Unlock()
				select {
				case ch <- rest:
				default:
				}
			} else {
				// Buffer until registerAcceptCh is called. The race
				// (post-#99): with concurrent daemon dispatch, the
				// daemon can push cmdAccept BEFORE the driver registers
				// acceptChs[port] — Listen() registers AFTER the
				// cmdBind reply, but a peer's dial can race the bind
				// reply through different worker goroutines on the
				// daemon side. Same pattern as pendRecv for cmdRecv.
				c.pendAccept[port] = append(c.pendAccept[port], rest)
				c.acceptMu.Unlock()
			}
		}
	default:
		// Unknown unsolicited cmd — drop. The daemon should never send
		// reqID=0 with a cmd outside this set; if a test or future
		// addition does, dropping is the safe default.
	}
}

// cleanup closes channels when readLoop exits (daemon disconnect).
func (c *ipcClient) cleanup() {
	close(c.doneCh)

	// Clear any active waiter. The in-flight sendAndWaitTimeout selects on
	// doneCh and will return "daemon disconnected"; dropping the slot here
	// keeps a racing late reply from being delivered after shutdown.
	c.waiterMu.Lock()
	c.activeWaiter = nil
	c.waiterMu.Unlock()

	// Close all receive channels
	c.recvMu.Lock()
	for id, ch := range c.recvChs {
		close(ch)
		delete(c.recvChs, id)
	}
	c.recvMu.Unlock()

	// Close all accept channels (H12 fix)
	c.acceptMu.Lock()
	for port, ch := range c.acceptChs {
		close(ch)
		delete(c.acceptChs, port)
	}
	c.acceptMu.Unlock()
}

// writeFrame builds a `[cmd][body...]` envelope and writes it under
// writeMu so frames don't interleave on the wire.
func (c *ipcClient) writeFrame(cmd byte, body []byte) error {
	if len(body) > ipcutil.MaxMessageSize-ipcEnvelopeHeaderSize {
		return fmt.Errorf("ipc frame too large: %d bytes", len(body))
	}
	buf := make([]byte, ipcEnvelopeHeaderSize+len(body))
	buf[0] = cmd
	copy(buf[1:], body)
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return ipcutil.Write(c.conn, buf)
}

// send is a fire-and-forget write — used for cmdSend/cmdSendTo where
// the daemon does not reply. Acquires only writeMu (not waitMu), so
// concurrent fire-and-forget sends are never blocked behind a reply wait.
func (c *ipcClient) send(data []byte) error {
	if len(data) < 1 {
		return fmt.Errorf("ipc: empty message")
	}
	err := c.writeFrame(data[0], data[1:])
	if err == nil && data[0] == cmdClose {
		c.sentClose.Store(true)
	}
	return err
}

// sendAndWait sends a request and waits for the reply.
func (c *ipcClient) sendAndWait(data []byte, expectCmd byte) ([]byte, error) {
	return c.sendAndWaitTimeout(data, expectCmd, 0)
}

// deliverReply hands a reply frame to the active waiter, if any.
//
// A frame is delivered only when there is an active waiter AND the frame's
// cmd is what that waiter expects (or cmdError, which is valid for any
// request). Anything else is dropped:
//   - no active waiter: the request already timed out / was abandoned, or
//     this is a duplicate;
//   - cmd mismatch: a stale reply for a PRIOR (abandoned) request that
//     happens to arrive while a different request is in flight — delivering
//     it would mis-correlate, so it is dropped and the current waiter stays
//     armed for its own reply.
//
// The active waiter's channel has capacity 1 and is single-use, so the send
// never blocks. When a frame is delivered the slot is cleared so a second
// (duplicate) frame for the same request is dropped rather than re-delivered.
func (c *ipcClient) deliverReply(resp *pendingResponse) {
	if isConfirmAnswer(resp) {
		c.waiterMu.Lock()
		w := c.confirmWaiter
		c.confirmWaiter = nil
		c.waiterMu.Unlock()
		if w != nil {
			w.ch <- resp
		}
		return
	}
	c.waiterMu.Lock()
	w := c.activeWaiter
	if w == nil || (resp.cmd != w.expect && resp.cmd != cmdError) {
		c.waiterMu.Unlock()
		return
	}
	c.activeWaiter = nil
	c.waiterMu.Unlock()
	w.ch <- resp
}

// isConfirmAnswer reports whether resp is the daemon's answer to a confirmed
// send: cmdSendToOK, or an error from its handler — "sendto: ..." from a
// daemon that supports confirmed sends, "unknown command: 0x39" from one that
// predates them. Fire-and-forget cmdSendTo is never answered, so nothing else
// produces these.
func isConfirmAnswer(resp *pendingResponse) bool {
	if resp.cmd == cmdSendToOK {
		return true
	}
	if resp.cmd != cmdError || len(resp.payload) < 2 {
		return false
	}
	msg := string(resp.payload[2:])
	return strings.HasPrefix(msg, "sendto: ") ||
		strings.HasPrefix(msg, fmt.Sprintf("unknown command: 0x%02X", cmdSendToConfirm))
}

// sendConfirmAndWait writes a cmdSendToConfirm request and waits for its
// answer. The IPC has no request IDs, so a confirmed send that times out is
// still answered later. Its answer is recognised by content, so it can never
// be taken as another kind of request's reply; to keep it from being taken as
// the next confirmed send's, confirmSem stays held until it has arrived (or
// the connection is gone). The caller gets its timeout at once and the
// request/reply lane (waitSem) is released then, so other requests are not
// held up; only the next confirmed send waits, and it gets
// ErrConfirmQueueTimeout, nothing sent, if the answer never comes.
//
// queueTimeout bounds the wait for a turn, replyTimeout the wait for the
// answer once the request is written — time spent queued behind another
// request does not count against it.
func (c *ipcClient) sendConfirmAndWait(data []byte, queueTimeout, replyTimeout time.Duration) (*pendingResponse, error) {
	qt := time.NewTimer(queueTimeout)
	defer qt.Stop()
	select {
	case c.confirmSem <- struct{}{}:
	case <-c.doneCh:
		return nil, fmt.Errorf("daemon disconnected")
	case <-qt.C:
		return nil, ErrConfirmQueueTimeout
	}
	select {
	case c.waitSem <- struct{}{}:
	case <-c.doneCh:
		<-c.confirmSem
		return nil, fmt.Errorf("daemon disconnected")
	case <-qt.C:
		<-c.confirmSem
		return nil, ErrConfirmQueueTimeout
	}
	w := &ipcWaiter{expect: cmdSendToOK, ch: make(chan *pendingResponse, 1)}
	c.waiterMu.Lock()
	c.confirmWaiter = w
	c.waiterMu.Unlock()
	release := func() {
		c.waiterMu.Lock()
		if c.confirmWaiter == w {
			c.confirmWaiter = nil
		}
		c.waiterMu.Unlock()
		<-c.confirmSem
	}
	if err := c.writeFrame(data[0], data[1:]); err != nil {
		<-c.waitSem
		release()
		return nil, err
	}
	rt := time.NewTimer(replyTimeout)
	defer rt.Stop()
	select {
	case resp := <-w.ch:
		<-c.waitSem
		<-c.confirmSem
		return resp, nil
	case <-c.doneCh:
		<-c.waitSem
		release()
		return nil, fmt.Errorf("daemon disconnected")
	case <-rt.C:
	}
	<-c.waitSem
	go func() {
		select {
		case <-w.ch:
		case <-c.doneCh:
		}
		release()
	}()
	return nil, ErrConfirmTimeout
}

// registerWaiter installs a fresh active waiter for a request expecting
// expect (or cmdError) and returns it. Any previous waiter is replaced;
// since waitSem serialises callers there is normally at most one, but
// replacing defensively guarantees a stale slot never lingers.
func (c *ipcClient) registerWaiter(expect byte) *ipcWaiter {
	c.waiterMu.Lock()
	w := &ipcWaiter{expect: expect, ch: make(chan *pendingResponse, 1)}
	c.activeWaiter = w
	c.waiterMu.Unlock()
	return w
}

// abandonWaiter clears the active slot iff it is still w (pointer identity).
// Called on timeout/disconnect so a reply that arrives afterwards finds no
// active waiter and is dropped by deliverReply. If deliverReply already
// consumed the slot (reply won the race), this is a no-op.
func (c *ipcClient) abandonWaiter(w *ipcWaiter) {
	c.waiterMu.Lock()
	if c.activeWaiter == w {
		c.activeWaiter = nil
	}
	c.waiterMu.Unlock()
}

// sendAndWaitTimeout serialises at most one request/reply pair at a time
// via waitSem. timeout=0 means wait forever. The timer is started BEFORE
// acquiring the semaphore so the timeout applies to queue wait + reply
// wait combined — without this, goroutines queued behind the semaphore
// can't time out and pile up indefinitely under high concurrency.
//
// Stale-reply safety: the reply is delivered through a private, single-use
// waiter channel registered immediately before the request is written. On
// timeout/disconnect the waiter is abandoned, so a late reply for THIS
// request is dropped by deliverReply instead of being handed to the next
// caller (which would mis-correlate a stale conn_id / result).
//
// TODO(PILOT): full cross-process ordering correctness needs daemon-side
// request IDs echoed in every reply (coordinated daemon change + version
// bump). This client-side scheme only guarantees a late reply is not
// MIS-DELIVERED; it cannot recover the abandoned request's actual result.
func (c *ipcClient) sendAndWaitTimeout(data []byte, expectCmd byte, timeout time.Duration) ([]byte, error) {
	if len(data) < 1 {
		return nil, fmt.Errorf("ipc: empty request")
	}

	// Start the timer before acquiring the semaphore so queued goroutines
	// can bail out instead of waiting forever.
	var timer <-chan time.Time
	if timeout > 0 {
		t := time.NewTimer(timeout)
		defer t.Stop()
		timer = t.C
	}

	// Acquire the serialisation semaphore. Channel-based (not sync.Mutex)
	// so goroutines blocked here are woken by doneCh or timer.
	select {
	case c.waitSem <- struct{}{}:
	case <-c.doneCh:
		return nil, fmt.Errorf("daemon disconnected")
	case <-timer:
		return nil, fmt.Errorf("dial timeout")
	}
	defer func() { <-c.waitSem }()

	// Register the private reply slot BEFORE writing so readLoop can only
	// ever route this request's reply here; mismatched (stale) frames are
	// dropped by deliverReply and never reach w.ch.
	w := c.registerWaiter(expectCmd)

	if err := c.writeFrame(data[0], data[1:]); err != nil {
		c.abandonWaiter(w)
		return nil, err
	}

	select {
	case resp := <-w.ch:
		if resp.cmd == cmdError {
			if len(resp.payload) >= 2 {
				return nil, fmt.Errorf("daemon: %s", string(resp.payload[2:]))
			}
			return nil, fmt.Errorf("daemon error")
		}
		if resp.cmd != expectCmd {
			return nil, fmt.Errorf("ipc: unexpected reply 0x%02X (want 0x%02X)", resp.cmd, expectCmd)
		}
		return resp.payload, nil
	case <-c.doneCh:
		c.abandonWaiter(w)
		return nil, fmt.Errorf("daemon disconnected")
	case <-timer:
		// Abandon the slot so the late reply is dropped, not handed to the
		// next caller.
		c.abandonWaiter(w)
		return nil, fmt.Errorf("dial timeout")
	}
}

// H12 fix: per-port accept channel management.
// Drains any cmdAccept frames buffered in pendAccept (the post-#99
// race window between cmdBind reply and acceptChs registration).
func (c *ipcClient) registerAcceptCh(port uint16) chan []byte {
	ch := make(chan []byte, 64)
	c.acceptMu.Lock()
	c.acceptChs[port] = ch
	pending := c.pendAccept[port]
	delete(c.pendAccept, port)
	c.acceptMu.Unlock()
	for _, data := range pending {
		select {
		case ch <- data:
		default:
		}
	}
	return ch
}

func (c *ipcClient) registerRecvCh(connID uint32) chan []byte {
	ch := make(chan []byte, 256)
	c.recvMu.Lock()
	c.recvChs[connID] = ch
	// Drain any data that arrived before registration. Hold recvMu
	// across the drain so a concurrent dispatchPush(cmdCloseOK) for the
	// same connID can't race with these sends — without this guard, the
	// FIN handler at dispatchPush:250 closes the channel mid-drain and
	// chansend1 panics on a closed channel (issue #105 §4.8 race).
	// The drain is bounded by len(pendRecv[connID]) which is small —
	// data only buffers in pendRecv during the brief window between
	// the daemon dispatching cmdRecv and the driver's Accept calling
	// registerRecvCh, and never exceeds a single slow-path frame batch.
	pending := c.pendRecv[connID]
	delete(c.pendRecv, connID)
	for _, data := range pending {
		ch <- data
	}
	c.recvMu.Unlock()
	return ch
}

func (c *ipcClient) unregisterRecvCh(connID uint32) {
	c.recvMu.Lock()
	defer c.recvMu.Unlock()
	delete(c.recvChs, connID)
}
