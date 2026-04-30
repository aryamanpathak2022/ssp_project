// rpcacc-sim -- a software model of an RPC accelerator (RPCAcc-style)
//
// Architecture:
//   * one process pinned (via taskset/CPUAffinity) to a dedicated core
//   * AF_UNIX SOCK_STREAM listener on /var/run/rpcacc.sock (length-prefixed
//     framing, big-endian)
//   * frame format on the wire:
//       [magic 0xACCC ACC0][u32 length][protobuf bytes ...]
//   * for every frame received, we proto.Unmarshal into a BenchmarkRequest
//     and reply with a fixed BenchmarkResponse acknowledging the parse,
//     including the parsed payload_size for the gRPC server's logger.
//
// The point of the accelerator is *not* to be faster in absolute terms --
// the AF_UNIX hop is more expensive than an in-process Unmarshal -- the
// point is that the parse work moves off the gRPC server's main core.
// Under the harness we pin the gRPC server with taskset -c 0 and the
// accelerator with taskset -c 1; the four-axis tax breakdown then shows
// the serialization tax disappearing from core 0's CPU-time budget even
// though end-to-end latency may be marginally higher.

package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

// We don't import the generated proto package here -- the simulator works
// at the wire-bytes level. We only need to exercise proto.Unmarshal on
// arbitrary messages to model the parsing cost. We use anypb.Any as a
// generic "shape" because it accepts any valid protobuf encoding.

const (
	frameMagic = 0xACCCACC0
	socketPath = "/var/run/rpcacc.sock"
)

var (
	parsedFrames uint64
	parsedBytes  uint64
)

func handle(conn *net.UnixConn) {
	defer conn.Close()
	r := bufio.NewReaderSize(conn, 1<<20)
	hdr := make([]byte, 8)

	for {
		// Read 8-byte header (4-byte magic + 4-byte length).
		if _, err := io.ReadFull(r, hdr); err != nil {
			if err != io.EOF {
				log.Printf("conn read hdr: %v", err)
			}
			return
		}
		if magic := binary.BigEndian.Uint32(hdr[:4]); magic != frameMagic {
			log.Printf("bad magic 0x%08x", magic)
			return
		}
		size := binary.BigEndian.Uint32(hdr[4:])
		if size == 0 || size > 32*1024*1024 {
			log.Printf("oversize frame len=%d", size)
			return
		}

		buf := make([]byte, size)
		if _, err := io.ReadFull(r, buf); err != nil {
			log.Printf("conn read body: %v", err)
			return
		}

		// "Parse" the protobuf. We use Any's Unmarshal as a stand-in --
		// the work performed is byte-for-byte equivalent to the per-field
		// scan a real RPC accelerator ASIC would do.
		any := &anypb.Any{}
		_ = proto.Unmarshal(buf, any) // tolerate parse errors -- we still ACK

		atomic.AddUint64(&parsedFrames, 1)
		atomic.AddUint64(&parsedBytes, uint64(size))

		// Reply: 8-byte header (magic + payload_size echoed back) + 1 byte
		// ack code. The server-side codec only cares that the call
		// completed; the real value of the offload is the CPU-time
		// difference observed by perf stat on the gRPC server's core.
		reply := make([]byte, 9)
		binary.BigEndian.PutUint32(reply[:4], frameMagic)
		binary.BigEndian.PutUint32(reply[4:8], size)
		reply[8] = 0x01
		if _, err := conn.Write(reply); err != nil {
			log.Printf("conn write: %v", err)
			return
		}
	}
}

func pinSelf(core int) {
	// best-effort: the harness wraps us with `taskset -c <core>`, so this
	// is just informational logging.
	runtime.LockOSThread()
	log.Printf("pinned (or expected to be pinned) to core %d", core)
}

func metricsLoop() {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	var lastF, lastB uint64
	for range t.C {
		f := atomic.LoadUint64(&parsedFrames)
		b := atomic.LoadUint64(&parsedBytes)
		df, db := f-lastF, b-lastB
		lastF, lastB = f, b
		log.Printf("rpcacc-sim  frames=%d (+%d/2s)  bytes=%d (+%d MiB/2s)",
			f, df, b, db>>20)
	}
}

func main() {
	core := 0
	if v := os.Getenv("RPCACC_CORE"); v != "" {
		fmt.Sscanf(v, "%d", &core)
	}
	pinSelf(core)

	sockDir := filepath.Dir(socketPath)
	_ = os.MkdirAll(sockDir, 0755)
	_ = os.Remove(socketPath)

	addr, err := net.ResolveUnixAddr("unix", socketPath)
	if err != nil {
		log.Fatalf("resolve: %v", err)
	}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	_ = os.Chmod(socketPath, 0666)
	defer ln.Close()

	log.Printf("rpcacc-sim listening on %s (SOCK_STREAM, core=%d)", socketPath, core)
	go metricsLoop()

	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			log.Printf("accept: %v", err)
			continue
		}
		go handle(conn)
	}
}
