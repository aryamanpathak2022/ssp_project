package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
)

// No bpf2go — we load the pre-compiled .o file directly via LoadCollectionSpec.

// Event type constants matching the eBPF program
const (
	EventTCPSendMsg  = 1
	EventTCPRecvMsg  = 2
	EventTCPConnect  = 3
	EventIPQueueXmit = 4
	EventTCPV4Rcv    = 5
)

// Event matches the C struct in the eBPF program (must be identical layout)
type Event struct {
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
}

// JSONEvent is the JSON-serializable version
type JSONEvent struct {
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
	default:
		return fmt.Sprintf("UNKNOWN_%d", t)
	}
}

func intToIP(n uint32) string {
	ip := make(net.IP, 4)
	binary.LittleEndian.PutUint32(ip, n)
	return ip.String()
}

func main() {
	log.SetFlags(log.Ltime | log.Lmicroseconds)
	log.Println("=== PerfMon eBPF Probe Loader ===")

	// Path to the pre-compiled eBPF object file
	objPath := "/app/ebpf/perfmon_probe.o"
	if p := os.Getenv("EBPF_OBJ_PATH"); p != "" {
		objPath = p
	}
	log.Printf("Loading eBPF object from %s ...", objPath)

	// Load the ELF .o file into a CollectionSpec
	spec, err := ebpf.LoadCollectionSpec(objPath)
	if err != nil {
		log.Fatalf("FATAL: Failed to load collection spec from %s: %v", objPath, err)
	}
	log.Println("[OK] eBPF collection spec loaded")

	// Log what programs/maps were found
	log.Println("  Programs found:")
	for name, p := range spec.Programs {
		log.Printf("    - %s (type: %s, section: %s)", name, p.Type, p.SectionName)
	}
	log.Println("  Maps found:")
	for name, m := range spec.Maps {
		log.Printf("    - %s (type: %s)", name, m.Type)
	}

	// Load into the kernel
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		log.Fatalf("FATAL: Failed to load eBPF collection into kernel: %v", err)
	}
	defer coll.Close()
	log.Println("[OK] eBPF programs and maps loaded into kernel")

	// Helper to find a program by section name prefix (e.g. "kprobe/tcp_sendmsg")
	findProg := func(section string) *ebpf.Program {
		for _, p := range spec.Programs {
			if p.SectionName == section {
				return coll.Programs[p.Name]
			}
		}
		// Also try by name directly
		if prog, ok := coll.Programs[section]; ok {
			return prog
		}
		return nil
	}

	// Attach kprobes
	var links []link.Link

	attachKprobe := func(kernelFn string, section string) {
		prog := findProg(section)
		if prog == nil {
			log.Printf("[WARN] Program not found for section %q, skipping kprobe/%s", section, kernelFn)
			return
		}
		l, err := link.Kprobe(kernelFn, prog, nil)
		if err != nil {
			log.Printf("[WARN] Failed to attach kprobe/%s: %v", kernelFn, err)
			return
		}
		links = append(links, l)
		log.Printf("[OK] Attached kprobe/%s", kernelFn)
	}

	attachKretprobe := func(kernelFn string, section string) {
		prog := findProg(section)
		if prog == nil {
			log.Printf("[WARN] Program not found for section %q, skipping kretprobe/%s", section, kernelFn)
			return
		}
		l, err := link.Kretprobe(kernelFn, prog, nil)
		if err != nil {
			log.Printf("[WARN] Failed to attach kretprobe/%s: %v", kernelFn, err)
			return
		}
		links = append(links, l)
		log.Printf("[OK] Attached kretprobe/%s", kernelFn)
	}

	// TCP sendmsg hooks (Socket layer - outgoing data)
	attachKprobe("tcp_sendmsg", "kprobe/tcp_sendmsg")
	attachKretprobe("tcp_sendmsg", "kretprobe/tcp_sendmsg")

	// TCP recvmsg hooks (Socket layer - incoming data)
	attachKprobe("tcp_recvmsg", "kprobe/tcp_recvmsg")
	attachKretprobe("tcp_recvmsg", "kretprobe/tcp_recvmsg")

	// IP queue xmit hook (IP layer - packet transmission)
	// On kernel 6.x+, ip_queue_xmit may be renamed to __ip_queue_xmit
	attachKprobe("ip_queue_xmit", "kprobe/ip_queue_xmit")
	attachKprobe("__ip_queue_xmit", "kprobe/__ip_queue_xmit")

	// TCP v4 receive hook (Transport layer - incoming packets)
	attachKprobe("tcp_v4_rcv", "kprobe/tcp_v4_rcv")

	defer func() {
		for _, l := range links {
			l.Close()
		}
	}()

	log.Printf("[OK] Total probes attached: %d", len(links))
	if len(links) == 0 {
		log.Fatal("FATAL: No probes were attached. Cannot continue.")
	}

	log.Println("Hook points active:")
	log.Println("  - Socket layer:    tcp_sendmsg, tcp_recvmsg (kprobe + kretprobe)")
	log.Println("  - IP layer:        ip_queue_xmit (kprobe)")
	log.Println("  - Transport layer: tcp_v4_rcv (kprobe)")
	log.Println("")
	log.Println("Listening for events on ring buffer... (Ctrl+C to stop)")
	log.Println("==========================================")

	// Open ring buffer reader from the "events" map
	eventsMap := coll.Maps["events"]
	if eventsMap == nil {
		log.Fatal("FATAL: 'events' ring buffer map not found in eBPF collection")
	}

	rd, err := ringbuf.NewReader(eventsMap)
	if err != nil {
		log.Fatalf("FATAL: Failed to open ring buffer reader: %v", err)
	}
	defer rd.Close()

	// Handle signals for clean shutdown
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)

	// Open log file for PoC output
	logFile, err := os.OpenFile("/data/perfmon_output.jsonl", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		log.Printf("[WARN] Could not open log file: %v, logging to stdout only", err)
	} else {
		defer logFile.Close()
		log.Printf("[OK] Logging events to /data/perfmon_output.jsonl")
	}

	eventCount := 0
	startTime := time.Now()

	go func() {
		<-sig
		log.Printf("\n=== Shutting down PerfMon ===")
		log.Printf("Total events captured: %d in %v", eventCount, time.Since(startTime))
		rd.Close()
	}()

	for {
		record, err := rd.Read()
		if err != nil {
			if err == ringbuf.ErrClosed {
				break
			}
			log.Printf("[ERROR] Reading ring buffer: %v", err)
			continue
		}

		var event Event
		if err := binary.Read(bytes.NewBuffer(record.RawSample), binary.LittleEndian, &event); err != nil {
			log.Printf("[ERROR] Parsing event: %v", err)
			continue
		}

		eventCount++

		commLen := 0
		for i, b := range event.Comm {
			if b == 0 {
				commLen = i
				break
			}
			if i == len(event.Comm)-1 {
				commLen = len(event.Comm)
			}
		}

		je := JSONEvent{
			Timestamp:   time.Now().UTC().Format(time.RFC3339Nano),
			TimestampNs: event.TimestampNs,
			PID:         event.PID,
			TID:         event.TID,
			EventType:   eventTypeName(event.EventType),
			Size:        event.Size,
			LatencyNs:   event.LatencyNs,
			LatencyUs:   float64(event.LatencyNs) / 1000.0,
			Comm:        string(event.Comm[:commLen]),
		}

		if event.SAddr != 0 {
			je.SrcAddr = intToIP(event.SAddr)
		}
		if event.DAddr != 0 {
			je.DstAddr = intToIP(event.DAddr)
		}
		if event.SPort != 0 {
			je.SrcPort = event.SPort
		}
		if event.DPort != 0 {
			je.DstPort = event.DPort
		}

		jsonBytes, _ := json.Marshal(je)

		// Print to stdout
		fmt.Println(string(jsonBytes))

		// Write to log file
		if logFile != nil {
			logFile.Write(jsonBytes)
			logFile.Write([]byte("\n"))
		}
	}

	// Print summary statistics
	log.Println("==========================================")
	log.Printf("=== PerfMon Session Summary ===")
	log.Printf("Duration: %v", time.Since(startTime))
	log.Printf("Total events: %d", eventCount)
}
