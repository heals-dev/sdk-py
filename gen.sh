#!/usr/bin/env bash
# Regenerates src/heals/_pb from proto/heals/v1/probe.proto (a copy of the
# heals protocol, kept in step by heals-dev/app's tools/sync-sdks.sh).
# Generated code is committed. Needs the dev dependencies (grpcio-tools).
set -euo pipefail
cd "$(dirname "$0")"
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
uv run --group dev python -m grpc_tools.protoc -I proto \
  --python_out="$out" --pyi_out="$out" --grpc_python_out="$out" \
  heals/v1/probe.proto
rm -f src/heals/_pb/probe_pb2*.py src/heals/_pb/probe_pb2*.pyi
cp "$out"/heals/v1/probe_pb2.py "$out"/heals/v1/probe_pb2.pyi "$out"/heals/v1/probe_pb2_grpc.py src/heals/_pb/
# The generated grpc module imports "heals.v1"; inside this package it is relative.
sed -i.bak 's/^from heals\.v1 import probe_pb2 as/from . import probe_pb2 as/' src/heals/_pb/probe_pb2_grpc.py
rm -f src/heals/_pb/*.bak
echo "generated src/heals/_pb"
