// sockmap loader: attaches the sock_ops + sk_msg programs to a cgroup so
// every TCP connection inside that cgroup is eligible for in-kernel
// redirect (i.e. no traversal of tcp_sendmsg / ip_queue_xmit / loopback).
//
// We attach to the host cgroup root by default because the gRPC server and
// the bench client live in two sibling docker containers; the docker
// bridge is in the same network namespace as the host's cgroup root for
// the purposes of sock_ops attach. Override via SOCKMAP_CGROUP env var.

package main

import (
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

func main() {
	log.SetFlags(log.Ltime | log.Lmicroseconds)
	log.Println("=== sockmap loader (kernel-bypass for co-located gRPC) ===")

	objPath := "/app/ebpf/sockmap/sockmap.o"
	if p := os.Getenv("SOCKMAP_OBJ_PATH"); p != "" {
		objPath = p
	}
	cgroupPath := os.Getenv("SOCKMAP_CGROUP")
	if cgroupPath == "" {
		cgroupPath = "/sys/fs/cgroup"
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

	sockOps := coll.Programs["bpf_sockops_v4"]
	skMsg := coll.Programs["bpf_sk_msg_v4"]
	sockHash := coll.Maps["sock_ops_map"]
	if sockOps == nil || skMsg == nil || sockHash == nil {
		log.Fatalf("missing programs/maps in elf")
	}

	// Attach sock_ops to the cgroup -- this lets our prog run on every
	// TCP_CONNECT_CB / *_ESTABLISHED_CB inside the cgroup and populate the
	// sockhash.
	cg, err := link.AttachCgroup(link.CgroupOptions{
		Path:    cgroupPath,
		Attach:  ebpf.AttachCGroupSockOps,
		Program: sockOps,
	})
	if err != nil {
		log.Fatalf("AttachCgroup(sock_ops): %v", err)
	}
	defer cg.Close()
	log.Printf("[ok] sock_ops attached to cgroup %s", cgroupPath)

	// Attach sk_msg to the SOCKHASH using the legacy BPF_PROG_ATTACH path.
	// The kernel does not currently expose BPF_LINK_CREATE for sk_msg, so
	// we use the older RawAttachProgram syscall here.
	if err := link.RawAttachProgram(link.RawAttachProgramOptions{
		Target:  sockHash.FD(),
		Program: skMsg,
		Attach:  ebpf.AttachSkMsgVerdict,
	}); err != nil {
		log.Fatalf("RawAttachProgram(sk_msg): %v", err)
	}
	defer func() {
		_ = link.RawDetachProgram(link.RawDetachProgramOptions{
			Target:  sockHash.FD(),
			Program: skMsg,
			Attach:  ebpf.AttachSkMsgVerdict,
		})
	}()
	log.Printf("[ok] sk_msg attached to SOCKHASH(fd=%d)", sockHash.FD())

	log.Println("kernel bypass active. Ctrl-C to detach.")

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)

	statsMap := coll.Maps["stats"]
	go func() {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for range t.C {
			var v0, v1, v2 uint64
			var k uint32
			k = 0; _ = statsMap.Lookup(&k, &v0)
			k = 1; _ = statsMap.Lookup(&k, &v1)
			k = 2; _ = statsMap.Lookup(&k, &v2)
			log.Printf("sockmap stats  upserts=%d redirect_attempts=%d redirect_ok=%d", v2, v0, v1)
		}
	}()

	<-sig
	log.Println("detaching")
}
