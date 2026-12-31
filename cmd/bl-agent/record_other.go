//go:build !linux

package main

import (
	"flag"

	"github.com/buildlens/buildlens/pkg/agent"
)

func record(args []string) error {
	fs := flag.NewFlagSet("record", flag.ContinueOnError)
	out := fs.String("out", "events.jsonl", "events output file")
	duration := fs.Duration("duration", 0, "max capture duration (0 for until signal)")
	debug := fs.Bool("debug", false, "stream raw events")
	probes := fs.String("probes", "all", "which probes to attach")
	noJSON := fs.Bool("no-json", false, "disable json file output")
	statsOut := fs.String("stats-out", "", "optional telemetry stats output file")
	canaryPaths := fs.String("canary-paths", "", "comma-separated decoy canary paths")
	stepMarker := fs.String("step-marker", "", "optional path to CI step boundary marker file")
	heartbeat := fs.String("heartbeat", "", "optional path to write periodic liveness heartbeat")
	version := fs.String("version", Version, "agent version string recorded in stats")
	if err := fs.Parse(args); err != nil {
		return err
	}

	return agent.Record(agent.RecordOptions{
		OutPath:        *out,
		Duration:       *duration,
		Debug:          *debug,
		Probes:         *probes,
		NoJSON:         *noJSON,
		StatsOut:       *statsOut,
		CanaryPaths:    parseAllowHosts(*canaryPaths),
		StepMarkerPath: *stepMarker,
		HeartbeatPath:  *heartbeat,
		Version:        *version,
	})
}
