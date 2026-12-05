package main

import (
	"crypto/tls"
	"net/http"
	"path/filepath"

	"go.etcd.io/etcd/client/pkg/v3/transport"
)

func meshTLS(dir, identity string) transport.TLSInfo {
	return transport.TLSInfo{
		CertFile:      filepath.Join(dir, identity+".pem"),
		KeyFile:       filepath.Join(dir, identity+".key"),
		TrustedCAFile: filepath.Join(dir, "mesh-ca.pem"),
		MinVersion:    tls.VersionTLS12,
	}
}

func serveHTTPS(server *http.Server, dir string) error {
	server.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	return server.ListenAndServeTLS(filepath.Join(dir, "api.pem"), filepath.Join(dir, "api.key"))
}
