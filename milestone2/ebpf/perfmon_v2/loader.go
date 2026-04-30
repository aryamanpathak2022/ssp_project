// perfmon_v2 -- user-space loader for the unified Data Center Tax probe.
//
// Responsibilities:
//   * load the compiled ELF (perfmon_v2.o) and attach every kprobe /
//     kretprobe / tracepoint described in the C source
//   * stamp the "current run mode" into the eBPF mode_map. The harness
//     refreshes this tag (e.g. POSTs to /modes via a tiny HTTP endpoint
//     here, or the operator can rewrite it offline) before each benchmark
//   * stream events from the ring buffer into a tagged JSONL file under
//     /data so the analyser can correlate them with ghz/wrk2 runs
//
// Output schema is a strict superset of the Milestone 1 event schema, so
// the legacy analysis scripts keep working.

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
)

const modeLen = 32

const (
	EventTCPSendMsg   = 1
	EventTCPRecvMsg   = 2
	EventTCPConnect   = 3
	EventIPQueueXmit  = 4
	EventTCPV4Rcv     = 5
	EventSysSendto    = 6
	EventSysRecvfrom  = 7
	EventSysSendmsg   = 8
	EventSysRecvmsg   = 9
	EventSkbCopyIter  = 10
)

type rawEvent struct {
	TimestampNs uint64
	PID         uint32
	TID         uint32
	EventType   uint32
	Size        uint32
	LatencyNs   uint64
	SAddr       uint32
	DAddr       uint32
	SPort       uint16
	DPort       uint16
	Comm        [16]byte
	Mode        [modeLen]byte
}

type jsonEvent struct {
	Timestamp   string  `json:"timestamp"`
	TimestampNs uint64  `json:"timestamp_ns"`
	PID         uint32  `json:"pid"`
	TID         uint32  `json:"tid"`
	EventType   string  `json:"event_type"`
	Size        uint32  `json:"size_bytes"`
	LatencyNs   uint64  `json:"latency_ns"`
	LatencyUs   float64 `json:"latency_us"`
	SrcAddr     string  `json:"src_addr,omitempty"`
	DstAddr     string  `json:"dst_addr,omitempty"`
	SrcPort     uint16  `json:"src_port,omitempty"`
	DstPort     uint16  `json:"dst_port,omitempty"`
	Comm        string  `json:"comm"`
	Mode        string  `json:"mode"`
}

func eventTypeName(t uint32) string {
	switch t {
	case EventTCPSendMsg:
		return "TCP_SENDMSG"
	case EventTCPRecvMsg:
		return "TCP_RECVMSG"
	case EventTCPConnect:
		return "TCP_CONNECT"
	case EventIPQueueXmit:
		return "IP_QUEUE_XMIT"
	case EventTCPV4Rcv:
		return "TCP_V4_RCV"
	case EventSysSendto:
		return "SYS_SENDTO"
	case EventSysRecvfrom:
		return "SYS_RECVFROM"
	case EventSysSendmsg:
		return "SYS_SENDMSG"
	case EventSysRecvmsg:
		return "SYS_RECVMSG"
	case EventSkbCopyIter:
		return "SKB_COPY_ITER"
	default:
		return fmt.Sprintf("UNKNOWN_%d", t)
	}
}

func intToIP(n uint32) string {
	ip := make(net.IP, 4)
	binary.LittleEndian.PutUint32(ip, n)
	return ip.String()
}

// modeServer exposes a tiny HTTP API on port 9090 so the harness can rotate
// the current benchmark tag without restarting the loader. Writing
//   POST /mode  body=grpc-baseline-1MB
// updates mode_map[0]; subsequent events carry the new tag.
type modeServer struct {
	mu    sync.Mutex
	cur   string
	apply func(string) error
}

func (m *modeServer) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		m.mu.Lock()
		defer m.mu.Unlock()
		_, _ = io.WriteString(w, m.cur)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "GET or POST", http.StatusMethodNotAllowed)
		return
	}
	body, _ := io.ReadAll(r.Body)
	tag := strings.TrimSpace(string(body))
	if len(tag) >= modeLen {
		tag = tag[:modeLen-1]
	}
	if err := m.apply(tag); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	m.mu.Lock()
	m.cur = tag
	m.mu.Unlock()
	log.Printf("[perfmon_v2] mode tag updated -> %q", tag)
	_, _ = io.WriteString(w, "ok\n")
}

func setMode(modeMap *ebpf.Map, tag string) error {
	var buf [modeLen]byte
	copy(buf[:], tag)
	var key uint32 = 0
	return modeMap.Update(&key, &buf, ebpf.UpdateAny)
}

func main() {
	log.SetFlags(log.Ltime | log.Lmicroseconds)
	log.Println("=== perfmon_v2 unified Data Center Tax probe ===")

	objPath := "/app/ebpf/perfmon_v2/perfmon_v2.o"
	if p := os.Getenv("EBPF_OBJ_PATH"); p != "" {
		objPath = p
	}
	log.Printf("loading %s", objPath)

	spec, err := ebpf.LoadCollectionSpec(objPath)
	if err != nil {
		log.Fatalf("LoadCollectionSpec: %v", err)
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		log.Fatalf("NewCollection: %v", err)
	}
	defer coll.Close()

	findProg := func(section string) *ebpf.Program {
		for _, p := range spec.Programs {
			if p.SectionName == section {
				return coll.Programs[p.Name]
			}
		}
		return nil
	}

	var links []link.Link
	attachKprobe := func(fn, sec string) {
		p := findProg(sec)
		if p == nil {
			log.Printf("[skip] %s -- no prog", sec)
			return
		}
		l, err := link.Kprobe(fn, p, nil)
		if err != nil {
			log.Printf("[warn] kprobe/%s: %v", fn, err)
			return
		}
		links = append(links, l)
		log.Printf("[ok] kprobe/%s", fn)
	}
	attachKretprobe := func(fn, sec string) {
		p := findProg(sec)
		if p == nil {
			return
		}
		l, err := link.Kretprobe(fn, p, nil)
		if err != nil {
			log.Printf("[warn] kretprobe/%s: %v", fn, err)
			return
		}
		links = append(links, l)
		log.Printf("[ok] kretprobe/%s", fn)
	}
	attachTracepoint := func(group, name, sec string) {
		p := findProg(sec)
		if p == nil {
			return
		}
		l, err := link.Tracepoint(group, name, p, nil)
		if err != nil {
			log.Printf("[warn] tracepoint/%s/%s: %v", group, name, err)
			return
		}
		links = append(links, l)
		log.Printf("[ok] tracepoint/%s/%s", group, name)
	}

	// M1 hooks (kept for backward compatibility)
	attachKprobe("tcp_sendmsg", "kprobe/tcp_sendmsg")
	attachKretprobe("tcp_sendmsg", "kretprobe/tcp_sendmsg")
	attachKprobe("tcp_recvmsg", "kprobe/tcp_recvmsg")
	attachKretprobe("tcp_recvmsg", "kretprobe/tcp_recvmsg")
	attachKprobe("ip_queue_xmit", "kprobe/ip_queue_xmit")
	attachKprobe("__ip_queue_xmit", "kprobe/__ip_queue_xmit")
	attachKprobe("tcp_v4_rcv", "kprobe/tcp_v4_rcv")

	// M2 syscall tracepoints
	attachTracepoint("syscalls", "sys_enter_sendto", "tracepoint/syscalls/sys_enter_sendto")
	attachTracepoint("syscalls", "sys_enter_recvfrom", "tracepoint/syscalls/sys_enter_recvfrom")
	attachTracepoint("syscalls", "sys_enter_sendmsg", "tracepoint/syscalls/sys_enter_sendmsg")
	attachTracepoint("syscalls", "sys_enter_recvmsg", "tracepoint/syscalls/sys_enter_recvmsg")

	// M2 memory-copy probe
	attachKprobe("skb_copy_datagram_iter", "kprobe/skb_copy_datagram_iter")

	defer func() {
		for _, l := range links {
			_ = l.Close()
		}
	}()

	if len(links) == 0 {
		log.Fatal("no probes attached")
	}
	log.Printf("attached %d probes", len(links))

	// Initial mode tag from env
	mode := os.Getenv("STACK")
	if mode == "" {
		mode = "unknown"
	}
	if err := setMode(coll.Maps["mode_map"], mode); err != nil {
		log.Fatalf("set mode: %v", err)
	}
	log.Printf("initial mode tag = %q", mode)

	// Optional mode-update HTTP endpoint
	ms := &modeServer{
		cur: mode,
		apply: func(t string) error {
			return setMode(coll.Maps["mode_map"], t)
		},
	}
	go func() {
		http.HandleFunc("/mode", ms.handle)
		_ = http.ListenAndServe(":9090", nil)
	}()

	// Open ring buffer
	rd, err := ringbuf.NewReader(coll.Maps["events"])
	if err != nil {
		log.Fatalf("ringbuf reader: %v", err)
	}
	defer rd.Close()

	// JSONL output -- one file per server process restart so the harness
	// can clearly delimit a session.
	outDir := "/data"
	_ = os.MkdirAll(outDir, 0755)
	outPath := filepath.Join(outDir, "perfmon_v2.jsonl")
	logFile, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		log.Printf("[warn] cannot open %s: %v", outPath, err)
	} else {
		defer logFile.Close()
		log.Printf("writing events to %s", outPath)
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sig
		log.Println("shutting down")
		_ = rd.Close()
	}()

	count := 0
	start := time.Now()
	for {
		rec, err := rd.Read()
		if err != nil {
			if err == ringbuf.ErrClosed {
				break
			}
			log.Printf("ringbuf.Read: %v", err)
			continue
		}
		var ev rawEvent
		if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &ev); err != nil {
			continue
		}
		count++

		commLen := 0
		for i, b := range ev.Comm {
			if b == 0 {
				commLen = i
				break
			}
			if i == len(ev.Comm)-1 {
				commLen = len(ev.Comm)
			}
		}
		modeStr := string(bytes.TrimRight(ev.Mode[:], "\x00"))

		je := jsonEvent{
			Timestamp:   time.Now().UTC().Format(time.RFC3339Nano),
			TimestampNs: ev.TimestampNs,
			PID:         ev.PID,
			TID:         ev.TID,
			EventType:   eventTypeName(ev.EventType),
			Size:        ev.Size,
			LatencyNs:   ev.LatencyNs,
			LatencyUs:   float64(ev.LatencyNs) / 1000.0,
			Comm:        string(ev.Comm[:commLen]),
			Mode:        modeStr,
		}
		if ev.SAddr != 0 {
			je.SrcAddr = intToIP(ev.SAddr)
		}
		if ev.DAddr != 0 {
			je.DstAddr = intToIP(ev.DAddr)
		}
		if ev.SPort != 0 {
			je.SrcPort = ev.SPort
		}
		if ev.DPort != 0 {
			je.DstPort = ev.DPort
		}

		out, _ := json.Marshal(je)
		// Drop noisy comms to keep JSONL small. Userspace can still get
		// the unfiltered stream off stdout.
		if !strings.Contains(je.Comm, "perfmon") &&
			!strings.Contains(je.Comm, "kworker") {
			fmt.Println(string(out))
			if logFile != nil {
				logFile.Write(out)
				logFile.Write([]byte("\n"))
			}
		}
	}

	log.Printf("captured %d events in %v", count, time.Since(start))
}
