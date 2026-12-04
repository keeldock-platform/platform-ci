package main

import (
	"strings"
	"testing"

	provider "github.com/keeldock-platform/ci-kit/internal/github"
	"github.com/keeldock-platform/ci-kit/internal/unitsynthetic"
)

func TestUnitRegistrationBindingsRefuseForeignCallerAndSource(t *testing.T) {
	current := unitsynthetic.Context{Repository: "fixture/control", Actor: "operator",
		WorkflowID: "3", ControlSHA: strings.Repeat("a", 40), CallerRepositoryID: 1,
		SourceRepository: "fixture/source", SourceRepositoryID: 2,
		SourceMapSHA256: strings.Repeat("b", 64)}
	registered := provider.Registration{
		Caller: provider.RegisteredCaller{Repository: current.Repository, ID: 1,
			Actor: current.Actor, WorkflowID: current.WorkflowID,
			WorkflowPath: ".github/workflows/source-ci.yml"},
		Source:     provider.RegisteredRepository{Repository: current.SourceRepository, ID: 2},
		ControlSHA: current.ControlSHA, KitSHA: unitKitSHA,
		SourceMapSHA256: current.SourceMapSHA256}
	if registeredCaller(registered, current) != nil || registeredSource(registered, current) != nil {
		t.Fatal("current registration refused")
	}
	changes := []func(*provider.Registration){
		func(r *provider.Registration) { r.Caller.Actor = "foreign" },
		func(r *provider.Registration) { r.Caller.ID++ },
		func(r *provider.Registration) { r.Caller.Repository = "fixture/foreign" },
		func(r *provider.Registration) { r.Caller.WorkflowID = "4" },
		func(r *provider.Registration) { r.Caller.WorkflowPath = ".github/workflows/foreign.yml" },
		func(r *provider.Registration) { r.ControlSHA = strings.Repeat("c", 40) },
		func(r *provider.Registration) { r.KitSHA = strings.Repeat("d", 40) },
		func(r *provider.Registration) { r.Source.ID++ },
		func(r *provider.Registration) { r.Source.Repository = "fixture/foreign" },
		func(r *provider.Registration) { r.SourceMapSHA256 = strings.Repeat("e", 64) },
	}
	for _, change := range changes {
		foreign := registered
		change(&foreign)
		if registeredCaller(foreign, current) == nil && registeredSource(foreign, current) == nil {
			t.Fatal("foreign registration accepted")
		}
	}
}
