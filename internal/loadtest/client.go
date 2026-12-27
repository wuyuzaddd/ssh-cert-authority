package loadtest

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"time"
)

// NewTLSClient builds a TLS 1.3 client configured with the device mTLS
// certificate and the CA server trust root. Proxy discovery is disabled so
// loopback load traffic never goes through an HTTP proxy.
func NewTLSClient(identity *DeviceIdentity, serverCAPEM []byte, timeout time.Duration) (*http.Client, error) {
	if identity == nil {
		return nil, fmt.Errorf("device identity is required")
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(identity.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("marshal device key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(identity.CertPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("load device mTLS keypair: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(serverCAPEM) {
		return nil, fmt.Errorf("parse server CA PEM")
	}
	tlsConfig := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      roots,
		Certificates: []tls.Certificate{cert},
	}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          0,
		MaxIdleConnsPerHost:   128,
		MaxConnsPerHost:       0,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: time.Second,
		DisableCompression:    true,
		TLSClientConfig:       tlsConfig,
	}
	return &http.Client{Transport: transport, Timeout: timeout}, nil
}

// CloseIdle closes all pooled connections for a client (best effort).
func CloseIdle(client *http.Client) {
	if client == nil {
		return
	}
	if transport, ok := client.Transport.(*http.Transport); ok {
		transport.CloseIdleConnections()
	}
}
