// replica_probe reads one member's applied keys over its native etcd client port.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	client "go.etcd.io/etcd/client/v3"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) != 4 {
		return fmt.Errorf("usage: replica_probe ENDPOINT OPERATOR_TLS_DIR KEY")
	}
	endpoint, directory, key := os.Args[1], os.Args[2], os.Args[3]
	ca, err := os.ReadFile(filepath.Join(directory, "mesh-ca.pem"))
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return fmt.Errorf("invalid mesh CA")
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(directory, "client.pem"), filepath.Join(directory, "client.key"))
	if err != nil {
		return err
	}
	conn, err := client.New(client.Config{
		Endpoints: []string{endpoint}, DialTimeout: 2 * time.Second,
		TLS: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
	})
	if err != nil {
		return err
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	result, err := conn.Get(ctx, key, client.WithSerializable())
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result.Kvs)
}
