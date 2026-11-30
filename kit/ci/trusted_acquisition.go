// This source-free bridge is built inside the pinned maintained ci-kit module.
// It holds Acquire's checkout until the parent closes stdin, then calls Close.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/keeldock-platform/ci-kit/internal/acquire"
	"github.com/keeldock-platform/ci-kit/internal/config"
	provider "github.com/keeldock-platform/ci-kit/internal/github"
	"github.com/keeldock-platform/ci-kit/internal/process"
)

const kitSHA = "0d5b59ec236ac00aff2f173657adaa1e3c73ceb7"

func run() error {
	if len(os.Args) == 2 {
		if os.Args[1] == "get" {
			return acquire.ServeCredential(os.Stdin, os.Stdout, os.Getenv)
		}
		if os.Args[1] == "store" || os.Args[1] == "erase" {
			return nil
		}
		return acquire.ErrRefused
	}
	if len(os.Args) != 1 || os.Getenv("GITHUB_REPOSITORY") != "keeldock-platform/platform-ci" || os.Getenv("GITHUB_EVENT_NAME") != "workflow_dispatch" || os.Getenv("GITHUB_REF") != "refs/heads/main" || os.Getenv("GITHUB_WORKFLOW_REF") != "keeldock-platform/platform-ci/.github/workflows/core-three-platform.yml@refs/heads/main" || os.Getenv("GITHUB_SHA") != os.Getenv("REVIEWED_CONTROL_SHA") || os.Getenv("SOURCE_SHA") != os.Getenv("REVIEWED_SOURCE_SHA") || os.Getenv("BASE_SHA") != os.Getenv("REVIEWED_BASE_SHA") {
		return acquire.ErrRefused
	}
	raw := []byte(os.Getenv("SOURCE_MAP"))
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != os.Getenv("REVIEWED_SOURCE_MAP_SHA256") {
		return acquire.ErrRefused
	}
	sourceMap, err := acquire.ParseMap(raw, "core")
	if err != nil || len(sourceMap.Sources) != 1 {
		return acquire.ErrRefused
	}
	state := os.Getenv("ACQUISITION_STATE")
	kit := os.Getenv("TRUSTED_KIT_ROOT")
	if !filepath.IsAbs(state) || !filepath.IsAbs(kit) {
		return acquire.ErrRefused
	}
	ctx, cancel := context.WithTimeout(context.Background(), 110*time.Minute)
	defer cancel()
	sink := filepath.Join(state, "capture", "trusted-acquisition")
	if process.MakePrivateDir(sink) != nil {
		return acquire.ErrRefused
	}
	ctx = process.WithCaptureSink(ctx, sink)
	git, err := exec.LookPath("git")
	if err != nil {
		return err
	}
	helper, err := os.Executable()
	if err != nil {
		return err
	}
	request := acquire.Request{Map: sourceMap, RootSHA: os.Getenv("SOURCE_SHA"), BaseSHA: os.Getenv("BASE_SHA"), Workspace: filepath.Join(state, "owned-source"), Git: git, CredentialHelper: helper}
	request.VerifyRepository = func(ctx context.Context, s acquire.Source) error {
		client, err := provider.New(os.Getenv(s.SecretSlot), 30*time.Second, nil)
		if err != nil {
			return err
		}
		var metadata struct {
			ID       int64  `json:"id"`
			FullName string `json:"full_name"`
			Fork     bool   `json:"fork"`
		}
		status, err := client.Request(ctx, "GET", "repos/"+s.Owner+"/"+s.Repository, nil, &metadata)
		if err != nil || status != 200 || metadata.ID != s.RepositoryID || metadata.FullName != s.Owner+"/"+s.Repository || metadata.Fork {
			process.RetainAttempt(ctx, process.Spec{Argv: []string{"github-api", "repository-identity"}, Root: state, Cwd: "."}, fmt.Errorf("repository identity refused: HTTP %d", status))
			return acquire.ErrRefused
		}
		return nil
	}
	request.VerifySignatures = func(ctx context.Context, root, sha, base string) error {
		return provider.VerifySignaturesWithAuthority(ctx, root, sha, base, provider.SignerAuthority{KitRoot: kit, KitSHA: kitSHA})
	}
	request.ReadComposition = func(ctx context.Context, root string) ([]acquire.LockedSource, error) {
		cfg, err := config.Load(root, "")
		if err != nil || cfg.Concern != "core" || cfg.KitAPI != 1 || cfg.CompositionLock != "" {
			return nil, acquire.ErrRefused
		}
		return nil, nil
	}
	checkout, err := acquire.Acquire(ctx, request)
	if err != nil {
		return err
	}
	defer checkout.Close()
	_ = os.Unsetenv("SOURCE_READ_01")
	_ = os.Unsetenv("SOURCE_MAP")
	ready := struct {
		Root string `json:"root"`
		SHA  string `json:"sha"`
	}{checkout.Sources[sourceMap.Root], request.RootSHA}
	data, err := json.Marshal(ready)
	if err != nil {
		return err
	}
	file, err := process.CreatePrivateFile(filepath.Join(state, "acquired.pending"))
	if err != nil {
		return err
	}
	if _, err = file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	if err = os.Rename(filepath.Join(state, "acquired.pending"), filepath.Join(state, "acquired.json")); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { _, err := io.Copy(io.Discard, os.Stdin); done <- err }()
	select {
	case err = <-done:
	case <-ctx.Done():
		err = ctx.Err()
	}
	closeErr := checkout.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "FAIL")
		os.Exit(1)
	}
}
