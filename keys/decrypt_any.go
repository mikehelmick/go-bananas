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

package keys

import (
	"context"
	"errors"
	"fmt"
)

// maxDecryptKeys limits how many keys one [DecryptAny] call accepts.
const maxDecryptKeys = 8

var (
	// ErrNoKeyMatched is returned by [DecryptAny] when no key decrypted the
	// ciphertext.
	ErrNoKeyMatched = errors.New("keys: no key decrypted the ciphertext")

	// ErrKeyTypeUnknown is returned when a manager cannot find out a key's type,
	// and so cannot tell whether the key checks AAD.
	ErrKeyTypeUnknown = errors.New("keys: key type unknown")
)

var _ AADBinder = (*Filesystem)(nil)

// AADBinder reports whether a key checks additional authenticated data (AAD).
// [DecryptAny] does not use AAD with a [KeyManager] that does not implement it.
type AADBinder interface {
	// BindsAAD reports whether decrypting with keyID fails when the AAD differs
	// from the AAD given at encryption. The result is only valid if the error is
	// nil.
	BindsAAD(ctx context.Context, keyID string) (bool, error)
}

// DecryptKey is a key for [DecryptAny] to try.
type DecryptKey struct {
	// ID is the key ID, as passed to [KeyManager.Decrypt]. It must come from
	// configuration, never from the data being decrypted.
	ID string

	// NoAAD decrypts with this key without AAD, even if the caller passes some.
	// Set it only for an old key whose data was written without AAD: a match on
	// this key says nothing about the caller's AAD. If the key is an RSA key,
	// anyone with its public key can make a ciphertext that matches, so encrypting
	// the plaintext again does not show that it is genuine.
	NoAAD bool
}

// DecryptAny decrypts ciphertext with the first key in try that works, and
// returns the plaintext and that key's ID. Use it while moving data from one key
// to another: list the new key first, and encrypt the data again when an old key
// matched. It accepts 1 to 8 keys.
//
// If aad is not empty, a key is used only if km implements [AADBinder] and
// confirms that the key checks AAD. Other keys are skipped, unless they set
// [DecryptKey.NoAAD].
//
// If ctx ends, DecryptAny returns ctx.Err(). If no key works, it returns
// [ErrNoKeyMatched] with the number of keys tried and skipped, and no provider
// errors. That includes failures such as a missing permission or an unreachable
// KMS; call [KeyManager.Decrypt] with one key to see the cause.
func DecryptAny(ctx context.Context, km KeyManager, ciphertext, aad []byte, try ...DecryptKey) (plaintext []byte, keyID string, err error) {
	if n := len(try); n < 1 || n > maxDecryptKeys {
		return nil, "", fmt.Errorf("keys: DecryptAny needs 1 to %d keys, got %d", maxDecryptKeys, n)
	}

	binder, _ := km.(AADBinder)
	var tried, skipped int
	for _, k := range try {
		if err := ctx.Err(); err != nil {
			return nil, "", err
		}

		var keyAAD []byte
		if len(aad) > 0 && !k.NoAAD {
			if !bindsAAD(ctx, binder, k.ID) {
				skipped++
				continue
			}
			keyAAD = aad
		}

		tried++
		if plaintext, err := km.Decrypt(ctx, k.ID, ciphertext, keyAAD); err == nil {
			return plaintext, k.ID, nil
		}
	}

	// The last key may have failed because ctx ended.
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	return nil, "", fmt.Errorf("%w: %d tried, %d skipped because AAD could not be checked", ErrNoKeyMatched, tried, skipped)
}

// bindsAAD reports whether b confirms that the key checks AAD. A nil b or an
// error confirms nothing.
func bindsAAD(ctx context.Context, b AADBinder, keyID string) bool {
	if b == nil {
		return false
	}
	ok, err := b.BindsAAD(ctx, keyID)
	return err == nil && ok
}
