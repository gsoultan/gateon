// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

package managedcert

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/gsoultan/gateon/internal/config"
)

// Dir is where each node writes the certificates the gateway obtained
// itself, from the database.
func Dir() string { return filepath.Join(config.DataDir(), "certs", "managed") }

// Files are where a managed certificate is written for the TLS listener.
type Files struct {
	CertPath string
	KeyPath  string
}

// FilesOf names the files of certificate id under dir.
func FilesOf(dir, id string) Files {
	return Files{CertPath: filepath.Join(dir, id+".crt"), KeyPath: filepath.Join(dir, id+".key")}
}

// WriteFiles writes c's chain and key under dir (0700) as <id>.crt and
// <id>.key (0600), each through a temporary file and a rename, so a
// handshake never reads half a certificate. Every replica writes its own
// copy from the database.
func WriteFiles(dir string, c Certificate) (Files, error) {
	if c.ID == "" || c.CertPEM == "" || c.KeyPEM == "" {
		return Files{}, fmt.Errorf("managed certificate %q has nothing to write", c.ID)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Files{}, fmt.Errorf("create %s: %w", dir, err)
	}
	f := FilesOf(dir, c.ID)
	if err := writeAtomic(f.KeyPath, c.KeyPEM); err != nil {
		return Files{}, err
	}
	if err := writeAtomic(f.CertPath, c.CertPEM); err != nil {
		return Files{}, err
	}
	return f, nil
}

// WriteAtomic writes content to path (0600) through a temporary file in the
// same directory and a rename, so a reader never sees half of it.
func WriteAtomic(path, content string) error { return writeAtomic(path, content) }

func writeAtomic(path, content string) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".managed-*")
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}
