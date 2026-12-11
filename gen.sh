#!/usr/bin/env bash
# Regenerates src/heals/_pb from proto/heals/v1/probe.proto (a copy of the
# heals protocol, kept in step by heals-dev/app's tools/sync-sdks.sh).
# Generated code is committed. Needs protoc on PATH (35.1 or later; its
# version must not be newer than the protobuf runtime in uv.lock) and the
# project environment (uv sync), which brings grpclib's protoc plugin.
# Messages come from protoc itself, the service stub from grpclib.
set -euo pipefail
cd "$(dirname "$0")"
uv sync --locked --all-groups --quiet
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
protoc -I proto \
  --plugin=protoc-gen-grpclib_python=.venv/bin/protoc-gen-grpclib_python \
  --python_out="$out" --pyi_out="$out" --grpclib_python_out="$out" \
  heals/v1/probe.proto
rm -f src/heals/_pb/probe_pb2*.py src/heals/_pb/probe_pb2*.pyi src/heals/_pb/probe_grpc.py
cp "$out"/heals/v1/probe_pb2.py "$out"/heals/v1/probe_pb2.pyi "$out"/heals/v1/probe_grpc.py src/heals/_pb/
# The generated stub imports "heals.v1.probe_pb2"; inside this package it is relative.
sed -i.bak 's/^import heals\.v1\.probe_pb2$/from . import probe_pb2/; s/heals\.v1\.probe_pb2\./probe_pb2./g' src/heals/_pb/probe_grpc.py
rm -f src/heals/_pb/*.bak
echo "generated src/heals/_pb"
