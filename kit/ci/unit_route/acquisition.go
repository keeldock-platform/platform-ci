// This route-owned adapter is copied beside the established acquisition bridge.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strconv"

	"github.com/keeldock-platform/ci-kit/internal/acquire"
	provider "github.com/keeldock-platform/ci-kit/internal/github"
	"github.com/keeldock-platform/ci-kit/internal/unitsynthetic"
)

func init() {
	unitKitSHA = "6970cf7bb1f06770ea610da4b192318038b43c88"
	unitSourcePolicy = verifyUnitSource
}

func verifyUnitSource(ctx context.Context, root, source, base string) error {
	concern, _ := route(os.Getenv)
	mapping, err := acquire.ParseMap([]byte(os.Getenv("SOURCE_MAP")), concern)
	registered, registrationError := provider.RegistrationAt(ctx, root, base)
	callerID, idError := strconv.ParseInt(os.Getenv("GITHUB_REPOSITORY_ID"), 10, 64)
	if err != nil || registrationError != nil || idError != nil || len(mapping.Sources) != 1 {
		return acquire.ErrRefused
	}
	entry := mapping.Sources[0]
	digest := sha256.Sum256([]byte(os.Getenv("SOURCE_MAP")))
	current := unitsynthetic.Context{Repository: os.Getenv("GITHUB_REPOSITORY"),
		Actor: os.Getenv("GITHUB_ACTOR"), Ref: os.Getenv("GITHUB_REF"),
		WorkflowID: os.Getenv("REVIEWED_WORKFLOW_ID"), ControlSHA: os.Getenv("GITHUB_SHA"),
		KitSHA: unitKitSHA, SourceRepository: entry.Owner + "/" + entry.Repository,
		SourceRepositoryID: entry.RepositoryID, CallerRepositoryID: callerID,
		SourceMapSHA256: hex.EncodeToString(digest[:]), SourceSHA: source, BaseSHA: base}
	if concern == "canary" {
		return unitsynthetic.Verify(ctx, root, current)
	}
	if concern != "core" || registered.Concern != concern || registered.Incident ||
		!registered.CapacityAvailable {
		return acquire.ErrRefused
	}
	if err := registeredCaller(registered, current); err != nil {
		return err
	}
	return registeredSource(registered, current)
}

func registeredCaller(registered provider.Registration, current unitsynthetic.Context) error {
	if registered.Caller.Repository != current.Repository ||
		registered.Caller.ID != current.CallerRepositoryID || registered.Caller.Actor != current.Actor ||
		registered.Caller.WorkflowPath != ".github/workflows/source-ci.yml" ||
		registered.Caller.WorkflowID != current.WorkflowID ||
		registered.ControlSHA != current.ControlSHA || registered.KitSHA != unitKitSHA {
		return acquire.ErrRefused
	}
	return nil
}

func registeredSource(registered provider.Registration, current unitsynthetic.Context) error {
	if registered.Source.Repository != current.SourceRepository ||
		registered.Source.ID != current.SourceRepositoryID ||
		registered.SourceMapSHA256 != current.SourceMapSHA256 {
		return acquire.ErrRefused
	}
	return nil
}
