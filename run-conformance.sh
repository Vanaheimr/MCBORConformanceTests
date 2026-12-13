#!/usr/bin/env sh
# Runs the full Metrological CBOR conformance suite:
# selected runners, cross-feeds, judgement, and report.
cd "$(dirname "$0")" && exec node compare/run.mjs "$@"
