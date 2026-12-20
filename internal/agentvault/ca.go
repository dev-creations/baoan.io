package agentvault

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// CAManager manages the Baoan Agent Vault Root CA and signs ephemeral leaf certificates for MITM TLS.
type CAManager struct {
	rootCert    *x509.Certificate
	rootKey     *ecdsa.PrivateKey
	rootCertPEM []byte

	mu    sync.RWMutex
	cache map[string]*tls.Certificate
}

func NewCAManager(dataDir string) (*CAManager, error) {
	certPath := filepath.Join(dataDir, "baoan-agent-ca.crt")
	keyPath := filepath.Join(dataDir, "baoan-agent-ca.key")

	if certPEM, err := os.ReadFile(certPath); err == nil {
		if keyPEM, err := os.ReadFile(keyPath); err == nil {
			certBlock, _ := pem.Decode(certPEM)
			keyBlock, _ := pem.Decode(keyPEM)
			if certBlock != nil && keyBlock != nil {
				cert, err1 := x509.ParseCertificate(certBlock.Bytes)
				key, err2 := x509.ParseECPrivateKey(keyBlock.Bytes)
				if err1 == nil && err2 == nil {
					return &CAManager{
						rootCert:    cert,
						rootKey:     key,
						rootCertPEM: certPEM,
						cache:       make(map[string]*tls.Certificate),
					}, nil
				}
			}
		}
	}

	// Generate new ECDSA P-256 Root CA
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate agent CA key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"Baoan Agent Vault"},
			CommonName:   "Baoan Agent Vault Local CA",
		},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, fmt.Errorf("create agent CA cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if dataDir != "" {
		_ = os.MkdirAll(dataDir, 0o700)
		_ = os.WriteFile(certPath, certPEM, 0o644)
		_ = os.WriteFile(keyPath, keyPEM, 0o600)
	}

	return &CAManager{
		rootCert:    cert,
		rootKey:     priv,
		rootCertPEM: certPEM,
		cache:       make(map[string]*tls.Certificate),
	}, nil
}

func (m *CAManager) RootCertPEM() []byte {
	return m.rootCertPEM
}

// CertForHost returns a cached or newly signed leaf certificate for the requested hostname or IP.
func (m *CAManager) CertForHost(host string) (*tls.Certificate, error) {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	m.mu.RLock()
	if c, ok := m.cache[host]; ok && c.Leaf != nil && time.Now().Add(time.Hour).Before(c.Leaf.NotAfter) {
		m.mu.RUnlock()
		return c, nil
	}
	m.mu.RUnlock()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"Baoan Agent Vault"},
			CommonName:   host,
		},
		NotBefore:   time.Now().Add(-5 * time.Minute),
		NotAfter:    time.Now().Add(7 * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, m.rootCert, &priv.PublicKey, m.rootKey)
	if err != nil {
		return nil, err
	}
	leafCert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	tlsCert := &tls.Certificate{
		Certificate: [][]byte{der, m.rootCert.Raw},
		PrivateKey:  priv,
		Leaf:        leafCert,
	}

	m.mu.Lock()
	if len(m.cache) > 512 {
		m.cache = make(map[string]*tls.Certificate)
	}
	m.cache[host] = tlsCert
	m.mu.Unlock()
	return tlsCert, nil
}
