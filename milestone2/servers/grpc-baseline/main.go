// gRPC baseline server for the Data Center Tax benchmark (Milestone 2).
//
// This is the canonical, unoptimised path:
//   - default protobuf Marshal/Unmarshal (allocates fresh byte slices)
//   - default gRPC codec (one extra copy on the way to the wire)
//   - one TCP write per response (kernel's regular tcp_sendmsg path)
//
// We keep the implementation deliberately close to Milestone 1 so the
// optimisation deltas in grpc-zerocopy and the sockmap profile are easy to
// attribute. The only additions over Milestone 1 are:
//   - the new RunBenchmarkFast tiny-payload RPC used by the XDP fast-path
//   - explicit ServerCopies = 3 reporting (proto buffer -> codec buffer ->
//     HTTP/2 frame buffer)
//   - bidirectional streaming support unchanged

package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"time"

	pb "grpc-server/pb"

	"google.golang.org/grpc"
	"google.golang.org/grpc/reflection"
	"google.golang.org/protobuf/proto"
)

type benchmarkServer struct {
	pb.UnimplementedBenchmarkServiceServer
}

func (s *benchmarkServer) RunBenchmark(ctx context.Context, req *pb.BenchmarkRequest) (*pb.BenchmarkResponse, error) {
	recvTime := time.Now()

	// Re-marshal/unmarshal to obtain an explicit deserialization measurement
	// (the gRPC framework already deserialised once before our handler ran).
	deserStart := time.Now()
	marshaled, err := proto.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal-for-deser: %w", err)
	}
	var reqCopy pb.BenchmarkRequest
	if err := proto.Unmarshal(marshaled, &reqCopy); err != nil {
		return nil, fmt.Errorf("unmarshal-for-deser: %w", err)
	}
	deserDuration := time.Since(deserStart)

	payloadSize := req.PayloadSize
	if payloadSize <= 0 {
		payloadSize = int64(len(req.Payload))
	}
	if payloadSize <= 0 {
		payloadSize = 1024
	}

	responsePayload := make([]byte, payloadSize)
	_, _ = rand.Read(responsePayload)

	resp := &pb.BenchmarkResponse{
		RequestId:         req.RequestId,
		DeserializationNs: deserDuration.Nanoseconds(),
		Payload:           responsePayload,
		ServerTimestampNs: recvTime.UnixNano(),
		ServerCopies:      3, // proto -> codec -> http2-frame -> socket
		OffloadServed:     0,
	}

	serStart := time.Now()
	if _, err := proto.Marshal(resp); err != nil {
		return nil, fmt.Errorf("marshal-for-ser: %w", err)
	}
	resp.SerializationNs = time.Since(serStart).Nanoseconds()
	resp.ServerProcessingNs = time.Since(recvTime).Nanoseconds()

	log.Printf("[BASELINE] req=%s size=%d deser_ns=%d ser_ns=%d total_ns=%d",
		req.RequestId, payloadSize,
		deserDuration.Nanoseconds(), resp.SerializationNs, resp.ServerProcessingNs)

	return resp, nil
}

// RunBenchmarkFast is identical in semantics but advertised as the XDP
// fast-path target; if no XDP program is loaded it just runs as a normal RPC.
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

		payloadSize := req.PayloadSize
		if payloadSize <= 0 {
			payloadSize = int64(len(req.Payload))
		}
		if payloadSize <= 0 {
			payloadSize = 1024
		}
		responsePayload := make([]byte, payloadSize)
		_, _ = rand.Read(responsePayload)

		resp := &pb.BenchmarkResponse{
			RequestId:          req.RequestId,
			Payload:            responsePayload,
			ServerTimestampNs:  recvTime.UnixNano(),
			ServerProcessingNs: time.Since(recvTime).Nanoseconds(),
			ServerCopies:       3,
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

	grpcServer := grpc.NewServer(
		grpc.MaxRecvMsgSize(16*1024*1024),
		grpc.MaxSendMsgSize(16*1024*1024),
	)
	pb.RegisterBenchmarkServiceServer(grpcServer, &benchmarkServer{})
	reflection.Register(grpcServer)

	log.Printf("gRPC baseline server listening on %s", addr)
	if err := grpcServer.Serve(lis); err != nil {
		log.Fatalf("serve: %v", err)
	}
}
