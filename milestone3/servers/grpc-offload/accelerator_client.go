// Client for the rpcacc-sim AF_UNIX accelerator. Used by the offload codec
// to delegate Protobuf parsing off this CPU core.

package main

import (
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"sync"
	"time"
)

const (
	accFrameMagic = 0xACCCACC0
	accSocketPath = "/var/run/rpcacc.sock"
)

type accClient struct {
	mu   sync.Mutex
	conn net.Conn
}

func newAccClient() *accClient {
	c := &accClient{}
	c.dialWithRetry()
	return c
}

func (c *accClient) dialWithRetry() {
	for i := 0; i < 30; i++ {
		conn, err := net.Dial("unix", accSocketPath)
		if err == nil {
			c.conn = conn
			log.Printf("[acc] connected to %s", accSocketPath)
			return
		}
		log.Printf("[acc] dial(%s) attempt %d: %v", accSocketPath, i, err)
		time.Sleep(2 * time.Second)
	}
	log.Printf("[acc] gave up; offload disabled")
}

// Offload sends `payload` to the accelerator and waits for an ACK. Returns
// the size echoed back (which will equal len(payload) on success).
func (c *accClient) Offload(payload []byte) (uint32, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return 0, errors.New("accelerator not connected")
	}

	frame := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint32(frame[:4], accFrameMagic)
	binary.BigEndian.PutUint32(frame[4:8], uint32(len(payload)))
	copy(frame[8:], payload)
	if _, err := c.conn.Write(frame); err != nil {
		return 0, err
	}

	reply := make([]byte, 9)
	if _, err := io.ReadFull(c.conn, reply); err != nil {
		return 0, err
	}
	if got := binary.BigEndian.Uint32(reply[:4]); got != accFrameMagic {
		return 0, errors.New("bad reply magic")
	}
	return binary.BigEndian.Uint32(reply[4:8]), nil
}
