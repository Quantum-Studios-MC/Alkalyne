#!/usr/bin/env sh
cd "$(dirname "$0")"
go build -o alkalyne .
./alkalyne
