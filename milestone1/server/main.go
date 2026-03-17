package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"log"
	"net"
	"time"

	pb "grpc-server/pb"

	"google.golang.org/grpc"
	"google.golang.org/grpc/reflection"
	"google.golang.org/protobuf/proto"
)

const (
	port = ":50051"
)

type benchmarkServer struct {
	pb.UnimplementedBenchmarkServiceServer
}

// RunBenchmark handles unary RPC calls.
// It measures deserialization (implicit in gRPC), processes the request,
// and explicitly measures serialization of the response.
func (s *benchmarkServer) RunBenchmark(ctx context.Context, req *pb.BenchmarkRequest) (*pb.BenchmarkResponse, error) {
	recvTime := time.Now()

	// Measure deserialization: re-marshal and unmarshal to get explicit timing
	deserStart := time.Now()
	marshaled, err := proto.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal for deser measurement: %w", err)
	}
	var reqCopy pb.BenchmarkRequest
	err = proto.Unmarshal(marshaled, &reqCopy)
	if err != nil {
		return nil, fmt.Errorf("unmarshal for deser measurement: %w", err)
	}
	deserDuration := time.Since(deserStart)

	// Generate response payload of the requested size
	payloadSize := req.PayloadSize
	if payloadSize <= 0 {
		payloadSize = int64(len(req.Payload))
	}
	if payloadSize <= 0 {
		payloadSize = 1024 // default 1KB
	}

	responsePayload := make([]byte, payloadSize)
	_, _ = rand.Read(responsePayload)

	// Build response
	resp := &pb.BenchmarkResponse{
		RequestId:          req.RequestId,
		DeserializationNs:  deserDuration.Nanoseconds(),
		Payload:            responsePayload,
		ServerTimestampNs:  recvTime.UnixNano(),
	}

	// Measure serialization of the response
	serStart := time.Now()
	_, err = proto.Marshal(resp)
	if err != nil {
		return nil, fmt.Errorf("marshal for ser measurement: %w", err)
	}
	serDuration := time.Since(serStart)

	resp.SerializationNs = serDuration.Nanoseconds()
	resp.ServerProcessingNs = time.Since(recvTime).Nanoseconds()

	log.Printf("[RunBenchmark] req_id=%s payload_size=%d deser_ns=%d ser_ns=%d total_ns=%d",
		req.RequestId, payloadSize, deserDuration.Nanoseconds(), serDuration.Nanoseconds(), resp.ServerProcessingNs)

	return resp, nil
}

// StreamBenchmark handles bidirectional streaming RPCs.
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
		}

		if err := stream.Send(resp); err != nil {
			return err
		}
	}
}

func main() {
	lis, err := net.Listen("tcp", port)
	if err != nil {
		log.Fatalf("Failed to listen on %s: %v", port, err)
	}

	grpcServer := grpc.NewServer(
		grpc.MaxRecvMsgSize(16*1024*1024), // 16MB max message
		grpc.MaxSendMsgSize(16*1024*1024),
	)

	pb.RegisterBenchmarkServiceServer(grpcServer, &benchmarkServer{})
	reflection.Register(grpcServer) // Enable server reflection for ghz

	log.Printf("HyperProtoBench gRPC server listening on %s", port)
	if err := grpcServer.Serve(lis); err != nil {
		log.Fatalf("Failed to serve: %v", err)
	}
}
