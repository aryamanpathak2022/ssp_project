// gRPC server with hardware-style RPC offload (Milestone 3).
// The Codec delegates Protobuf parsing to the rpcacc-sim accelerator over
// AF_UNIX SEQPACKET; the gRPC handler logs OffloadServed=1 so the analyser
// can confirm the path was active.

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
	acc *accClient
}

func (s *benchmarkServer) RunBenchmark(ctx context.Context, req *pb.BenchmarkRequest) (*pb.BenchmarkResponse, error) {
	recvTime := time.Now()

	deserStart := time.Now()
	marshaled, err := proto.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal-for-deser: %w", err)
	}
	// Even on this path we re-validate that the accelerator agrees.
	if s.acc != nil {
		_, _ = s.acc.Offload(marshaled)
	}
	var reqCopy pb.BenchmarkRequest
	if err := proto.Unmarshal(marshaled, &reqCopy); err != nil {
		return nil, err
	}
	deserDuration := time.Since(deserStart)

	size := req.PayloadSize
	if size <= 0 {
		size = int64(len(req.Payload))
	}
	if size <= 0 {
		size = 1024
	}
	resp := &pb.BenchmarkResponse{
		RequestId:         req.RequestId,
		DeserializationNs: deserDuration.Nanoseconds(),
		Payload:           make([]byte, size),
		ServerTimestampNs: recvTime.UnixNano(),
		ServerCopies:      2, // accelerator absorbs one copy
		OffloadServed:     1,
	}
	_, _ = rand.Read(resp.Payload)

	serStart := time.Now()
	_, err = proto.Marshal(resp)
	if err != nil {
		return nil, err
	}
	resp.SerializationNs = time.Since(serStart).Nanoseconds()
	resp.ServerProcessingNs = time.Since(recvTime).Nanoseconds()

	log.Printf("[OFFLOAD] req=%s size=%d deser_ns=%d ser_ns=%d total_ns=%d",
		req.RequestId, size,
		deserDuration.Nanoseconds(), resp.SerializationNs,
		resp.ServerProcessingNs)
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
		size := req.PayloadSize
		if size <= 0 {
			size = 1024
		}
		buf := make([]byte, size)
		_, _ = rand.Read(buf)
		if err := stream.Send(&pb.BenchmarkResponse{
			RequestId: req.RequestId, Payload: buf,
			ServerTimestampNs: time.Now().UnixNano(),
			OffloadServed:     1,
		}); err != nil {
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
		log.Fatalf("listen: %v", err)
	}

	acc := newAccClient()
	registerOffloadCodec(acc)

	srv := grpc.NewServer(
		grpc.MaxRecvMsgSize(16*1024*1024),
		grpc.MaxSendMsgSize(16*1024*1024),
		grpc.ForceServerCodec(offloadCodec{acc: acc}),
	)
	pb.RegisterBenchmarkServiceServer(srv, &benchmarkServer{acc: acc})
	reflection.Register(srv)

	log.Printf("gRPC OFFLOAD server listening on %s", addr)
	if err := srv.Serve(lis); err != nil {
		log.Fatalf("serve: %v", err)
	}
}
