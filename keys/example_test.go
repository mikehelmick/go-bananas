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

package keys_test

import (
	"context"
	"fmt"
	"os"

	"github.com/mikehelmick/go-bananas/keys"
	// A cloud provider would be registered by blank-importing its sub-package,
	// e.g.:
	//   _ "github.com/mikehelmick/go-bananas/keys/gcp"
)

func ExampleKeyManagerFor() {
	// The FILESYSTEM provider is registered by the core package and is suitable
	// for local development and tests.
	km, err := keys.KeyManagerFor(context.Background(), &keys.Config{
		Type:           "FILESYSTEM",
		FilesystemRoot: "", // current working directory
	})
	if err != nil {
		panic(err)
	}

	fmt.Println(km != nil)
	// Output: true
}

func ExampleDecryptAny() {
	ctx := context.Background()

	root, err := os.MkdirTemp("", "keys")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(root)

	km, err := keys.NewFilesystem(ctx, &keys.Config{FilesystemRoot: root})
	if err != nil {
		panic(err)
	}

	// Key IDs come from configuration, never from the stored data.
	ekm := km.(keys.EncryptionKeyManager)
	ids := make([]string, 0, 2)
	for _, name := range []string{"old", "new"} {
		id, err := ekm.CreateEncryptionKey(ctx, "app", name)
		if err != nil {
			panic(err)
		}
		if _, err := ekm.CreateKeyVersion(ctx, id); err != nil {
			panic(err)
		}
		ids = append(ids, id)
	}
	oldKey, newKey := ids[0], ids[1]

	// Data under the old key was written without AAD.
	ciphertext, err := km.Encrypt(ctx, oldKey, []byte("hello"), nil)
	if err != nil {
		panic(err)
	}

	plaintext, keyID, err := keys.DecryptAny(ctx, km, ciphertext, []byte("user-1"),
		keys.DecryptKey{ID: newKey},
		keys.DecryptKey{ID: oldKey, NoAAD: true},
	)
	if err != nil {
		panic(err)
	}

	// A match on the old key means the data should be encrypted again.
	fmt.Println(string(plaintext), keyID == oldKey)
	// Output: hello true
}
