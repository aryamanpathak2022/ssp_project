// Zero-copy gRPC server (Software-level optimisation, Milestone 2).
//
// Differences vs grpc-baseline:
//   - registers the custom proto-zerocopy codec from codec.go
//   - reuses response payload backing arrays via a sync.Pool keyed by size
//   - reports ServerCopies = 1 (only the codec->wire copy remains)
//
// We deliberately leave the gRPC transport itself untouched: this isolates
// the impact of the software-level optimisation from the system-level
// (sockmap) and hardware-level (offload) ones in the comparative report.

package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sync"
	"time"

	pb "grpc-server/pb"

	"google.golang.org/grpc"
	"google.golang.org/grpc/reflection"
	"google.golang.org/protobuf/proto"
)

// payloadPool keeps response-payload backing arrays alive between calls so
// the kernel-bound bytes are not freshly allocated each request. We bucket
// by size to avoid serving an oversized buffer for a small response.
type payloadPool struct {
	pools sync.Map // size -> *sync.Pool
}

func (p *payloadPool) get(size int64) []byte {
	v, _ := p.pools.LoadOrStore(size, &sync.Pool{
		New: func() any {
			b := make([]byte, size)
			return &b
		},
	})
	bp := v.(*sync.Pool).Get().(*[]byte)
	return *bp
}

func (p *payloadPool) put(b []byte) {
	v, ok := p.pools.Load(int64(len(b)))
	if !ok {
		return
	}
	v.(*sync.Pool).Put(&b)
}

var pool = &payloadPool{}

type benchmarkServer struct {
	pb.UnimplementedBenchmarkServiceServer
}

func (s *benchmarkServer) RunBenchmark(ctx context.Context, req *pb.BenchmarkRequest) (*pb.BenchmarkResponse, error) {
	recvTime := time.Now()

	// Explicit deser timing -- but using MarshalAppend into a pooled buffer
	// to avoid heap traffic just for the measurement itself.
	deserStart := time.Now()
	tmpBuf := marshalPool.Get().(*[]byte)
	encoded, err := proto.MarshalOptions{}.MarshalAppend((*tmpBuf)[:0], req)
	if err != nil {
		marshalPool.Put(tmpBuf)
		return nil, fmt.Errorf("zerocopy deser-marshal: %w", err)
	}
	*tmpBuf = encoded
	var reqCopy pb.BenchmarkRequest
	if err := proto.Unmarshal(encoded, &reqCopy); err != nil {
		marshalPool.Put(tmpBuf)
		return nil, fmt.Errorf("zerocopy deser-unmarshal: %w", err)
	}
	marshalPool.Put(tmpBuf)
	deserDuration := time.Since(deserStart)

	payloadSize := req.PayloadSize
	if payloadSize <= 0 {
		payloadSize = int64(len(req.Payload))
	}
	if payloadSize <= 0 {
		payloadSize = 1024
	}

	// Pull a backing buffer from the per-size pool; only the contents need
	// refreshing, not the allocation itself.
	respPayload := pool.get(payloadSize)
	_, _ = rand.Read(respPayload)

	resp := &pb.BenchmarkResponse{
		RequestId:         req.RequestId,
		DeserializationNs: deserDuration.Nanoseconds(),
		Payload:           respPayload,
		ServerTimestampNs: recvTime.UnixNano(),
		// proto -> codec uses MarshalAppend (no copy); codec -> wire still
		// pays exactly one copy for the gRPC HTTP/2 frame staging buffer.
		ServerCopies:  1,
		OffloadServed: 0,
	}

	// Time only the encode itself (codec does the pooling internally).
	serStart := time.Now()
	_, err = proto.MarshalOptions{}.MarshalAppend(nil, resp)
	if err != nil {
		return nil, err
	}
	resp.SerializationNs = time.Since(serStart).Nanoseconds()
	resp.ServerProcessingNs = time.Since(recvTime).Nanoseconds()

	log.Printf("[ZEROCOPY] req=%s size=%d deser_ns=%d ser_ns=%d copies=%d total_ns=%d",
		req.RequestId, payloadSize,
		deserDuration.Nanoseconds(), resp.SerializationNs,
		resp.ServerCopies, resp.ServerProcessingNs)

	return resp, nil
}

func (s *benchmarkServer) RunBenchmarkFast(ctx context.Context, req *pb.BenchmarkRequest) (*pb.BenchmarkResponse, error) {
	return s.RunBenchmark(ctx, req)
}

func (s *benchmarkServer) StreamBenchmark(stream pb.BenchmarkService_StreamBenchmarkServer) error {
	for {
		req, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		recvTime := time.Now()

		size := req.PayloadSize
		if size <= 0 {
			size = int64(len(req.Payload))
		}
		if size <= 0 {
			size = 1024
		}
		buf := pool.get(size)
		_, _ = rand.Read(buf)

		resp := &pb.BenchmarkResponse{
			RequestId:          req.RequestId,
			Payload:            buf,
			ServerTimestampNs:  recvTime.UnixNano(),
			ServerProcessingNs: time.Since(recvTime).Nanoseconds(),
			ServerCopies:       1,
		}
		if err := stream.Send(resp); err != nil {
			return err
		}
	}
}

func main() {
	addr := os.Getenv("LISTEN_ADDR")
	if addr == "" {
		addr = ":50051"
	}

	lis, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("listen %s: %v", addr, err)
	}

	// Force every method on this server to use our zero-copy codec.
	grpcServer := grpc.NewServer(
		grpc.MaxRecvMsgSize(16*1024*1024),
		grpc.MaxSendMsgSize(16*1024*1024),
		grpc.ForceServerCodec(zeroCopyCodec{}),
	)
	pb.RegisterBenchmarkServiceServer(grpcServer, &benchmarkServer{})
	reflection.Register(grpcServer)

	log.Printf("gRPC ZERO-COPY server listening on %s (codec=%s)", addr, codecName)
	if err := grpcServer.Serve(lis); err != nil {
		log.Fatalf("serve: %v", err)
	}
}
