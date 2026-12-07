#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Assura, Inc.
#
# ca-key-check.sh: lists the key type of every certificate a TLS server sends,
# so you can spot a P-256 certificate authority key in the chain.
# Read-only; connects to the server and prints what it finds.
# Usage: ./ca-key-check.sh www.example.com [port]
set -euo pipefail
host="${1:?usage: $0 hostname [port]}"
port="${2:-443}"
[[ "$host" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$ ]] || { echo "invalid hostname" >&2; exit 1; }
[[ "$port" =~ ^[0-9]{1,5}$ ]] || { echo "invalid port" >&2; exit 1; }
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
openssl s_client -connect "${host}:${port}" -servername "$host" -showcerts </dev/null 2>/dev/null \
  | awk -v d="$tmp" '/^Server certificate/{exit} /BEGIN CERTIFICATE/{n++} n{print > (d "/c" n ".pem")}'
for f in "$tmp"/c*.pem; do
  echo "== certificate $(basename "$f" .pem)"
  openssl x509 -in "$f" -noout -subject -issuer
  openssl x509 -in "$f" -noout -text | grep -E "Public Key Algorithm|ASN1 OID|NIST CURVE|Public-Key:" || true
done
