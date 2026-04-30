// xdp-fastpath loader. Attaches the XDP program to the named interface
// (XDP_FASTPATH_IFACE, default "eth0"). Tries native attachment first,
// falls back to xdpgeneric for veth on older kernels.
//
// Periodically dumps the per-CPU stats map so we have a number for the
// "what fraction of frames could a SmartNIC have parsed at the wire?"
// row of the final results table.

package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

func main() {
	log.SetFlags(log.Ltime | log.Lmicroseconds)
	objPath := "/app/offload/xdp-fastpath/xdp_fastpath.o"
	if p := os.Getenv("XDP_OBJ_PATH"); p != "" {
		objPath = p
	}
	ifaceName := os.Getenv("XDP_FASTPATH_IFACE")
	if ifaceName == "" {
		ifaceName = "eth0"
	}

	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		log.Fatalf("interface %s: %v", ifaceName, err)
	}

	spec, err := ebpf.LoadCollectionSpec(objPath)
	if err != nil {
		log.Fatalf("LoadCollectionSpec: %v", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		log.Fatalf("NewCollection: %v", err)
	}
	defer coll.Close()

	prog := coll.Programs["xdp_fastpath"]
	if prog == nil {
		log.Fatalf("xdp_fastpath prog not found")
	}

	xdpAttach := func(flags link.XDPAttachFlags) (link.Link, error) {
		return link.AttachXDP(link.XDPOptions{
			Program:   prog,
			Interface: iface.Index,
			Flags:     flags,
		})
	}

	xl, err := xdpAttach(link.XDPDriverMode)
	if err != nil {
		log.Printf("[warn] native XDP rejected: %v -- falling back to generic", err)
		xl, err = xdpAttach(link.XDPGenericMode)
		if err != nil {
			log.Fatalf("XDP attach (generic) failed: %v", err)
		}
		log.Println("[ok] XDP attached (xdpgeneric)")
	} else {
		log.Println("[ok] XDP attached (native)")
	}
	defer xl.Close()

	stats := coll.Maps["stats"]

	go func() {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		labels := []string{"packets_total", "packets_grpc", "packets_fastpath", "bytes_parsed"}
		for range t.C {
			for i, name := range labels {
				key := uint32(i)
				vals := make([]uint64, runtime_NumCPU())
				if err := stats.Lookup(&key, &vals); err != nil {
					continue
				}
				var sum uint64
				for _, v := range vals {
					sum += v
				}
				fmt.Printf("xdp_fastpath  %-20s %d\n", name, sum)
			}
			fmt.Println("---")
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Println("detaching XDP")
}

// runtime_NumCPU returns the number of online CPUs (cilium uses this same
// trick to size per-CPU maps on the host that loaded the program).
func runtime_NumCPU() int {
	n, err := ebpf.PossibleCPU()
	if err != nil {
		return 1
	}
	return n
}
