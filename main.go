package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	client "go.etcd.io/etcd/client/v3"
	"go.etcd.io/etcd/server/v3/embed"
	"golang.org/x/crypto/argon2"
)

const prefix = "/kotovault/v1/"
const manifestKey = prefix + "manifest"
const accountKey = prefix + "account"

type vaultAPI struct{ db *client.Client }

type account struct {
	Salt     []byte
	Verifier []byte
}

type mutation struct {
	ID       string `json:"id"`
	Base     int64  `json:"base"`
	Manifest []byte `json:"manifest"`
	RecordID string `json:"record_id"`
	Record   []byte `json:"record"`
	Delete   bool   `json:"delete,omitempty"`
}

type snapshot struct {
	Revision int64             `json:"revision"`
	Manifest []byte            `json:"manifest"`
	Records  map[string][]byte `json:"records"`
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	name := flag.String("name", "", "member name")
	dir := flag.String("dir", "", "member data directory")
	api := flag.String("api", "", "explicit IPv4 API bind address")
	peerURL := flag.String("peer", "", "member peer URL")
	peerListen := flag.String("peer-listen", "", "optional member peer listen URL")
	etcdURL := flag.String("etcd", "", "member client URL")
	peers := flag.String("peers", "", "initial cluster")
	endpoints := flag.String("endpoints", "", "all etcd client URLs")
	token := flag.String("cluster-token", "", "local cluster identifier")
	bootstrap := flag.Bool("bootstrap", false, "initialize local test account from stdin")
	resetLogin := flag.Bool("reset-login", false, "replace local login phrase and revoke sessions")
	restore := flag.Bool("restore", false, "import a verified vault export into an empty cluster from stdin")
	vaultID := flag.String("vault-id", "", "expected vault ID for export or restore")
	backupAuth := flag.String("backup-auth-file", "", "file containing approved backup token SHA-256 digests")
	tlsDir := flag.String("tls-dir", "", "node or operator TLS credentials directory")
	insecureStand := flag.Bool("insecure-local-stand", false, "allow plaintext for the legacy loopback test fixtures")
	pilot := flag.Bool("pilot", false, "allow explicitly bound IPv4 pilot interfaces with TLS")
	flag.Parse()

	if (*tlsDir != "") == *insecureStand {
		return errors.New("choose TLS credentials or explicitly select the plaintext test fixture")
	}
	if *pilot && *tlsDir == "" {
		return errors.New("pilot requires TLS")
	}
	scheme := "https"
	if *insecureStand {
		scheme = "http"
	}
	clusterEndpoints := strings.Split(*endpoints, ",")
	for _, endpoint := range clusterEndpoints {
		if _, err := meshURL(endpoint, scheme, *pilot); err != nil {
			return err
		}
	}
	dbConfig := client.Config{Endpoints: clusterEndpoints, DialTimeout: 3 * time.Second}
	if *tlsDir != "" {
		info := meshTLS(*tlsDir, "client")
		config, err := info.ClientConfig()
		if err != nil {
			return err
		}
		dbConfig.TLS = config
	}
	db, err := client.New(dbConfig)
	if err != nil {
		return err
	}
	defer db.Close()
	if *restore {
		if *bootstrap || *resetLogin {
			return errors.New("restore and bootstrap are separate operations")
		}
		return restoreVault(db, os.Stdin, *vaultID)
	}
	if *bootstrap || *resetLogin {
		if *bootstrap && *resetLogin {
			return errors.New("choose bootstrap or reset-login")
		}
		phrase, err := io.ReadAll(io.LimitReader(os.Stdin, 1025))
		if err != nil {
			return err
		}
		if len(phrase) < 16 || len(phrase) > 1024 {
			return errors.New("invalid test phrase length")
		}
		defer clear(phrase)
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		salt := make([]byte, 16)
		if _, err := rand.Read(salt); err != nil {
			return err
		}
		encoded, err := json.Marshal(account{salt, verifier(phrase, salt)})
		if err != nil {
			return err
		}
		guard := client.Compare(client.Version(accountKey), "=", 0)
		ops := []client.Op{client.OpPut(accountKey, string(encoded))}
		if *resetLogin {
			guard = client.Compare(client.Version(accountKey), ">", 0)
			ops = append(ops, client.OpDelete(prefix+"sessions/", client.WithPrefix()))
		}
		result, err := db.Txn(ctx).If(guard).Then(ops...).Commit()
		if err != nil {
			return err
		}
		if !result.Succeeded {
			if *resetLogin {
				return errors.New("account must be initialized before resetting login")
			}
			return errors.New("account already initialized")
		}
		return nil
	}

	cfg := embed.NewConfig()
	cfg.Name, cfg.Dir, cfg.InitialCluster, cfg.InitialClusterToken = *name, *dir, *peers, *token
	cfg.LogLevel = "error"
	cfg.AdvertisePeerUrls, err = meshURL(*peerURL, scheme, *pilot)
	if err != nil {
		return err
	}
	cfg.ListenPeerUrls = cfg.AdvertisePeerUrls
	if *peerListen != "" {
		cfg.ListenPeerUrls, err = meshURL(*peerListen, scheme, *pilot)
		if err != nil {
			return err
		}
	}
	cfg.ListenClientUrls, err = meshURL(*etcdURL, scheme, *pilot)
	if err != nil {
		return err
	}
	cfg.AdvertiseClientUrls = cfg.ListenClientUrls
	host, port, err := net.SplitHostPort(*api)
	ip := net.ParseIP(host)
	if err != nil || !validPort(port) || ip == nil || ip.To4() == nil ||
		(!*pilot && host != "127.0.0.1") ||
		(*pilot && !ip.IsLoopback() && !ip.IsGlobalUnicast()) {
		return errors.New("API requires an explicit IPv4 bind address and port")
	}
	for _, member := range strings.Split(*peers, ",") {
		_, address, _ := strings.Cut(member, "=")
		if _, err := meshURL(address, scheme, *pilot); err != nil {
			return err
		}
	}
	if *tlsDir != "" {
		cfg.PeerTLSInfo = meshTLS(*tlsDir, "peer")
		cfg.PeerTLSInfo.ClientCertAuth = true
		cfg.PeerTLSInfo.AllowedCNs = []string{"peer-a", "peer-b", "peer-c"}
		cfg.ClientTLSInfo = meshTLS(*tlsDir, "etcd")
		cfg.ClientTLSInfo.ClientCertAuth = true
		cfg.ClientTLSInfo.AllowedCNs = []string{"api-client-a", "api-client-b", "api-client-c", "operator"}
	}
	etcd, err := embed.StartEtcd(cfg)
	if err != nil {
		return err
	}
	defer etcd.Close()
	select {
	case <-etcd.Server.ReadyNotify():
	case err := <-etcd.Err():
		return err
	case <-time.After(25 * time.Second):
		return errors.New("etcd readiness timeout")
	}
	service := vaultAPI{db}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/login", service.login)
	mux.HandleFunc("GET /v1/vault", service.read)
	mux.HandleFunc("GET /v1/vault/revision", service.readRevision)
	mux.HandleFunc("PUT /v1/vault", service.write)
	if *backupAuth != "" {
		handler, err := backupExport(db, *vaultID, *backupAuth)
		if err != nil {
			return err
		}
		mux.HandleFunc("GET /v1/backup/export", handler)
	}
	server := http.Server{Addr: *api, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	}), ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 7 * time.Second, WriteTimeout: 8 * time.Second}
	if *tlsDir != "" {
		return serveHTTPS(&server, *tlsDir)
	}
	return server.ListenAndServe()
}

func validPort(raw string) bool {
	port, err := strconv.ParseUint(raw, 10, 16)
	return err == nil && port > 0
}

func meshURL(raw, scheme string, pilot bool) ([]url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != scheme || !validPort(u.Port()) ||
		u.User != nil || u.Path != "" || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("invalid etcd endpoint URL")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || ip.To4() == nil ||
		(!pilot && u.Hostname() != "127.0.0.1") ||
		(pilot && !ip.IsPrivate() && !ip.IsLoopback()) {
		return nil, errors.New("etcd endpoints must use an allowed private IPv4 address")
	}
	return []url.URL{*u}, nil
}

func verifier(phrase, salt []byte) []byte {
	return argon2.IDKey(phrase, salt, 3, 64*1024, 1, 32)
}

func decode(w http.ResponseWriter, r *http.Request, out any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 900*1024))
	decoder.DisallowUnknownFields()
	if decoder.Decode(out) != nil || decoder.Decode(new(any)) != io.EOF {
		http.Error(w, "invalid request", 400)
		return false
	}
	return true
}

func send(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func (a vaultAPI) login(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Phrase string `json:"phrase"`
	}
	if !decode(w, r, &request) {
		return
	}
	if len(request.Phrase) > 1024 {
		http.Error(w, "invalid credentials", 401)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	row, err := a.db.Get(ctx, accountKey)
	if err != nil {
		unavailable(w)
		return
	}
	var stored account
	if len(row.Kvs) != 1 || json.Unmarshal(row.Kvs[0].Value, &stored) != nil {
		http.Error(w, "account unavailable", 503)
		return
	}
	if subtle.ConstantTimeCompare(stored.Verifier, verifier([]byte(request.Phrase), stored.Salt)) != 1 {
		http.Error(w, "invalid credentials", 401)
		return
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		unavailable(w)
		return
	}
	lease, err := a.db.Grant(ctx, 15*60)
	if err != nil {
		unavailable(w)
		return
	}
	session := hex.EncodeToString(raw)
	result, err := a.db.Txn(ctx).If(client.Compare(client.ModRevision(accountKey), "=", row.Kvs[0].ModRevision)).
		Then(client.OpPut(sessionKey(session), "active", client.WithLease(lease.ID))).Commit()
	if err != nil || !result.Succeeded {
		unavailable(w)
		return
	}
	send(w, 200, map[string]string{"token": session})
}

func sessionKey(token string) string {
	hash := sha256.Sum256([]byte(token))
	return prefix + "sessions/" + hex.EncodeToString(hash[:])
}

func session(r *http.Request) string {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || !id(token, 32) {
		return ""
	}
	return sessionKey(token)
}

func id(value string, length int) bool {
	if len(value) != 2*length || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func unavailable(w http.ResponseWriter) { http.Error(w, "quorum unavailable", 503) }

func (a vaultAPI) read(w http.ResponseWriter, r *http.Request) {
	key := session(r)
	if key == "" {
		http.Error(w, "invalid session", 401)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	tx, err := a.db.Txn(ctx).If(client.Compare(client.Version(key), ">", 0)).
		Then(client.OpGet(manifestKey), client.OpGet(prefix+"records/", client.WithPrefix())).Commit()
	if err != nil {
		unavailable(w)
		return
	}
	if !tx.Succeeded {
		http.Error(w, "invalid session", 401)
		return
	}
	send(w, 200, snapshotFromTransaction(tx))
}

func (a vaultAPI) readRevision(w http.ResponseWriter, r *http.Request) {
	key := session(r)
	if key == "" {
		http.Error(w, "invalid session", 401)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	tx, err := a.db.Txn(ctx).If(client.Compare(client.Version(key), ">", 0)).
		Then(client.OpGet(manifestKey, client.WithKeysOnly())).Commit()
	if err != nil {
		unavailable(w)
		return
	}
	if !tx.Succeeded {
		http.Error(w, "invalid session", 401)
		return
	}
	var revision int64
	if keys := tx.Responses[0].GetResponseRange().Kvs; len(keys) != 0 {
		revision = keys[0].ModRevision
	}
	send(w, 200, map[string]int64{"revision": revision})
}

func (a vaultAPI) write(w http.ResponseWriter, r *http.Request) {
	key := session(r)
	if key == "" {
		http.Error(w, "invalid session", 401)
		return
	}
	var request mutation
	if !decode(w, r, &request) {
		return
	}
	manifestOnly := !request.Delete && request.RecordID == "" && len(request.Record) == 0
	validRecord := manifestOnly || (id(request.RecordID, 16) &&
		((request.Delete && request.Base > 0 && len(request.Record) == 0) ||
			(!request.Delete && len(request.Record) >= 40 && len(request.Record) <= 64*1024+40)))
	if !id(request.ID, 16) || request.Base < 0 || !validRecord ||
		len(request.Manifest) < 40 || len(request.Manifest) > 512*1024 {
		http.Error(w, "invalid envelope", 400)
		return
	}
	canonical, err := json.Marshal(request)
	if err != nil {
		http.Error(w, "invalid envelope", 400)
		return
	}
	hash := sha256.Sum256(canonical)
	receipt := key + "/operations/" + request.ID
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	current, err := a.db.Txn(ctx).If(client.Compare(client.Version(key), ">", 0)).Then(
		client.OpGet(manifestKey),
		client.OpGet(prefix+"records/", client.WithPrefix(), client.WithLimit(backupRecordLimit+1)),
		client.OpGet(key),
		client.OpGet(receipt),
	).Commit()
	if err != nil {
		unavailable(w)
		return
	}
	if !current.Succeeded {
		http.Error(w, "invalid session", 401)
		return
	}
	sessionRow := current.Responses[2].GetResponseRange().Kvs[0]
	if rows := current.Responses[3].GetResponseRange().Kvs; len(rows) == 1 {
		if subtle.ConstantTimeCompare(rows[0].Value, hash[:]) == 1 {
			send(w, 200, map[string]int64{"revision": rows[0].ModRevision})
			return
		}
		http.Error(w, "operation ID already used", http.StatusConflict)
		return
	}
	projected := snapshotFromTransaction(current)
	if projected.Revision != request.Base {
		http.Error(w, fmt.Sprintf("conflict at base revision %d", request.Base), http.StatusConflict)
		return
	}
	// A legacy vault already above the limit can still be reduced by deletion.
	legacyReduction := request.Delete && len(request.Manifest) <= len(projected.Manifest) && !fitsBackup(projected)
	projected.Manifest = request.Manifest
	if request.Delete {
		delete(projected.Records, request.RecordID)
	} else if !manifestOnly {
		projected.Records[request.RecordID] = request.Record
	}
	if !legacyReduction && (current.Responses[1].GetResponseRange().More || !fitsBackup(projected)) {
		http.Error(w, "vault exceeds backup capacity", http.StatusRequestEntityTooLarge)
		return
	}
	ops := []client.Op{
		client.OpPut(manifestKey, string(request.Manifest)),
		client.OpPut(receipt, string(hash[:]), client.WithLease(client.LeaseID(sessionRow.Lease))),
	}
	guards := []client.Cmp{
		client.Compare(client.Version(key), ">", 0),
		client.Compare(client.Version(receipt), "=", 0),
		// Record mutations advance the manifest, binding the capacity check to this write.
		client.Compare(client.ModRevision(manifestKey), "=", request.Base),
	}
	recordKey := prefix + "records/" + request.RecordID
	if request.Delete {
		guards = append(guards, client.Compare(client.Version(recordKey), ">", 0))
		ops = append(ops, client.OpDelete(recordKey))
	} else if !manifestOnly {
		ops = append(ops, client.OpPut(recordKey, string(request.Record)))
	}
	result, err := a.db.Txn(ctx).If(guards...).Then(ops...).Else(client.OpGet(key), client.OpGet(receipt)).Commit()
	if err != nil {
		unavailable(w)
		return
	}
	if result.Succeeded {
		send(w, 200, map[string]int64{"revision": result.Header.Revision})
		return
	}
	if len(result.Responses[0].GetResponseRange().Kvs) == 0 {
		http.Error(w, "invalid session", 401)
		return
	}
	if rows := result.Responses[1].GetResponseRange().Kvs; len(rows) == 1 && subtle.ConstantTimeCompare(rows[0].Value, hash[:]) == 1 {
		send(w, 200, map[string]int64{"revision": rows[0].ModRevision})
		return
	}
	http.Error(w, fmt.Sprintf("conflict at base revision %d", request.Base), 409)
}
