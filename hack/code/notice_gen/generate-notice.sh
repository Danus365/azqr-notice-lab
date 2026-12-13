#!/usr/bin/env bash
# Benign stand-in for azqr's NOTICE generator.
set -euo pipefail
go-licenses report ./... > NOTICE.md 2>/dev/null || echo "# NOTICE" > NOTICE.md
