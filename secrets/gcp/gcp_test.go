// Copyright 2026 the go-bananas authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package gcp

import (
	"context"
	"testing"

	secretmanager "cloud.google.com/go/secretmanager/apiv1"
	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"
)

// replyingManager returns a manager whose requests are answered by reply, which
// fills in resp. Nothing is sent, and there are no retries.
func replyingManager(tb testing.TB, reply func(resp proto.Message) error) *GoogleSecretManager {
	tb.Helper()

	conn, err := grpc.NewClient("passthrough:///unused",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithUnaryInterceptor(func(_ context.Context, _ string, _, resp any, _ *grpc.ClientConn, _ grpc.UnaryInvoker, _ ...grpc.CallOption) error {
			return reply(resp.(proto.Message))
		}))
	if err != nil {
		tb.Fatal(err)
	}
	client, err := secretmanager.NewClient(tb.Context(), option.WithGRPCConn(conn))
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = client.Close() })
	// The default options retry with a delay.
	client.CallOptions = &secretmanager.CallOptions{}
	return &GoogleSecretManager{client: client}
}

func TestGetSecretValue(t *testing.T) {
	t.Parallel()

	const name = "projects/p/secrets/s/versions/1"
	for _, tc := range []struct {
		name  string
		reply *secretmanagerpb.AccessSecretVersionResponse
		want  string
		ok    bool
	}{
		{"value", &secretmanagerpb.AccessSecretVersionResponse{Payload: &secretmanagerpb.SecretPayload{Data: []byte("s3cret")}}, "s3cret", true},
		{"no payload", &secretmanagerpb.AccessSecretVersionResponse{Name: name}, "", false},
	} {
		sm := replyingManager(t, func(resp proto.Message) error {
			proto.Merge(resp, tc.reply)
			return nil
		})
		got, err := sm.GetSecretValue(t.Context(), name)
		if got != tc.want || (err == nil) != tc.ok {
			t.Errorf("%s: GetSecretValue = %q, %v; want %q and success %t", tc.name, got, err, tc.want, tc.ok)
		}
	}
}
