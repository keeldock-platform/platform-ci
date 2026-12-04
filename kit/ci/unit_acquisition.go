// This unit-only adapter is copied beside the established acquisition bridge.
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
	unitKitSHA = "722e93a5c5d6bcea9e0f4aea67bc35ea4c9bf6a4"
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
		!registered.CapacityAvailable || registered.Caller.Repository != current.Repository ||
		registered.Caller.ID != callerID || registered.Caller.Actor != current.Actor ||
		registered.Caller.WorkflowPath != ".github/workflows/source-ci.yml" ||
		registered.Caller.WorkflowID != current.WorkflowID ||
		registered.Source.Repository != current.SourceRepository ||
		registered.Source.ID != current.SourceRepositoryID ||
		registered.ControlSHA != current.ControlSHA || registered.KitSHA != unitKitSHA ||
		registered.SourceMapSHA256 != current.SourceMapSHA256 {
		return acquire.ErrRefused
	}
	return nil
}
