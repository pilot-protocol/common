// SPDX-License-Identifier: AGPL-3.0-or-later

package driver

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/pilot-protocol/common/ipcutil"
)

// The daemon dispatches CmdClose asynchronously and drains its writer
// after EOF. Force that ordering without relying on scheduling or sleeps.
func TestDriverCloseDrains(t *testing.T) {
	for _, test := range []string{"late_ack", "stalled_peer"} {
		t.Run(test, func(t *testing.T) {
			ln, err := net.Listen("unix", shortSocketPath(t))
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			d, err := Connect(ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			peer, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			if err := peer.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			stream := &Conn{id: 42, ipc: d.ipc}
			if err := stream.Close(); err != nil {
				t.Fatal(err)
			}
			cmd, err := ipcutil.Read(peer)
			if err != nil || !bytes.Equal(cmd, []byte{cmdClose, 0, 0, 0, 42}) {
				t.Fatalf("CmdClose: got %x, %v", cmd, err)
			}
			closed := make(chan error, 1)
			go func() { closed <- d.Close() }()
			if _, err := ipcutil.Read(peer); !errors.Is(err, io.EOF) {
				t.Fatalf("expected a clean client EOF, got %v", err)
			}
			if test == "late_ack" {
				cmd[0] = cmdCloseOK
				if err := ipcutil.Write(peer, cmd); err != nil {
					t.Fatalf("daemon final CmdCloseOK after client EOF: %v", err)
				}
				peer.Close()
			}
			select {
			case err := <-closed:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("Driver.Close blocked on daemon shutdown")
			}
		})
	}
}
