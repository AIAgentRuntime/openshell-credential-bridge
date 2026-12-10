package gormstore_test

import (
	"context"
	"testing"

	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage/gormstore"
	"github.com/AIAgentRuntime/openshell-credential-bridge/internal/storage/storetest"
)

func TestOpenMemory(t *testing.T) {
	storetest.Run(t, func(t *testing.T) storage.ObjectStore {
		s, err := gormstore.OpenMemory(context.Background(), []byte("v"), true)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	})
}
