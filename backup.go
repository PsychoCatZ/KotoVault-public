package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"os"
	"strings"
	"time"

	client "go.etcd.io/etcd/client/v3"
)

const (
	backupFormat = 1
	backupLimit  = 1024 * 1024
	// Keep the full restore within etcd's default request and transaction limits.
	backupRecordLimit = 120
)

type vaultExport struct {
	Format  int    `json:"format"`
	VaultID string `json:"vault_id"`
	snapshot
}

func snapshotFromTransaction(tx *client.TxnResponse) snapshot {
	result := snapshot{Records: map[string][]byte{}}
	if rows := tx.Responses[0].GetResponseRange().Kvs; len(rows) == 1 {
		result.Revision, result.Manifest = rows[0].ModRevision, rows[0].Value
	}
	for _, row := range tx.Responses[1].GetResponseRange().Kvs {
		result.Records[strings.TrimPrefix(string(row.Key), prefix+"records/")] = row.Value
	}
	return result
}

func fitsBackup(state snapshot) bool {
	if len(state.Records) > backupRecordLimit {
		return false
	}
	// Budget for the longest possible etcd revision and any valid vault ID.
	state.Revision = math.MaxInt64
	payload, err := json.Marshal(vaultExport{backupFormat, strings.Repeat("0", 32), state})
	return err == nil && len(payload) <= backupLimit
}

func backupExport(db *client.Client, vaultID, authFile string) (http.HandlerFunc, error) {
	if !id(vaultID, 16) {
		return nil, errors.New("backup export requires the vault ID")
	}
	encoded, err := os.ReadFile(authFile)
	if err != nil {
		return nil, err
	}
	var digests [][]byte
	for _, value := range strings.Fields(string(encoded)) {
		digest, err := hex.DecodeString(value)
		if err != nil || len(digest) != sha256.Size {
			return nil, errors.New("invalid backup token digest")
		}
		digests = append(digests, digest)
	}
	if len(digests) == 0 {
		return nil, errors.New("backup export requires at least one approved token digest")
	}
	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || !id(token, 32) {
			http.Error(w, "invalid backup credentials", http.StatusUnauthorized)
			return
		}
		sum := sha256.Sum256([]byte(token))
		match := 0
		for _, digest := range digests {
			match |= subtle.ConstantTimeCompare(sum[:], digest)
		}
		if match != 1 {
			http.Error(w, "invalid backup credentials", http.StatusUnauthorized)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
		defer cancel()
		// Read both ranges in one linearizable transaction.
		tx, err := db.Txn(ctx).Then(
			client.OpGet(manifestKey),
			client.OpGet(prefix+"records/", client.WithPrefix(), client.WithLimit(backupRecordLimit+1)),
		).Commit()
		if err != nil {
			unavailable(w)
			return
		}
		export := vaultExport{backupFormat, vaultID, snapshotFromTransaction(tx)}
		if export.Revision == 0 {
			http.Error(w, "vault not initialized", http.StatusNotFound)
			return
		}
		if len(export.Records) > backupRecordLimit {
			http.Error(w, "vault exceeds stand backup limit", http.StatusRequestEntityTooLarge)
			return
		}
		payload, err := json.Marshal(export)
		if err != nil || len(payload) > backupLimit {
			http.Error(w, "vault exceeds stand backup limit", http.StatusRequestEntityTooLarge)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(payload)
	}, nil
}

func restoreVault(db *client.Client, reader io.Reader, vaultID string) error {
	data, err := io.ReadAll(io.LimitReader(reader, backupLimit+1))
	if err != nil {
		return err
	}
	if len(data) > backupLimit {
		return errors.New("export exceeds stand backup limit")
	}
	var export vaultExport
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&export) != nil || decoder.Decode(new(any)) != io.EOF ||
		!id(vaultID, 16) || export.VaultID != vaultID || export.Format != backupFormat ||
		export.Revision <= 0 || len(export.Manifest) < 40 || len(export.Manifest) > 512*1024 ||
		export.Records == nil || len(export.Records) > backupRecordLimit {
		return errors.New("invalid vault export")
	}
	ops := []client.Op{client.OpPut(manifestKey, string(export.Manifest))}
	for recordID, value := range export.Records {
		if !id(recordID, 16) || len(value) < 40 || len(value) > 64*1024+40 {
			return errors.New("invalid record envelope in export")
		}
		ops = append(ops, client.OpPut(prefix+"records/"+recordID, string(value)))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	result, err := db.Txn(ctx).If(
		client.Compare(client.Version(accountKey), "=", 0),
		client.Compare(client.Version(manifestKey), "=", 0),
	).Then(ops...).Commit()
	if err != nil {
		return err
	}
	if !result.Succeeded {
		return errors.New("restore requires a fresh cluster without a vault or account")
	}
	return nil
}
