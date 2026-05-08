#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════
# SLAID HIDS — Generate mTLS certificates for agent-central communication
# ═══════════════════════════════════════════════════════════════
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SSL_DIR="${SCRIPT_DIR}/../ssl"
CA_DIR="${SSL_DIR}"
AGENT_DIR="${SSL_DIR}/agents"

DAYS=365
CA_CN="SLAID Root CA"
CENTRAL_CN="SLAID Central Engine"

mkdir -p "$AGENT_DIR"

echo "[1/4] Generating CA private key..."
openssl genrsa -out "${CA_DIR}/ca.key" 4096 2>/dev/null

echo "[2/4] Generating CA certificate (CN=${CA_CN})..."
openssl req -new -x509 -days "${DAYS}" -key "${CA_DIR}/ca.key" \
    -out "${CA_DIR}/ca.crt" \
    -subj "/C=KE/ST=Nairobi/L=Nairobi/O=SLAID HIDS/CN=${CA_CN}"

echo "[3/4] Generating Central Engine certificate (CN=${CENTRAL_CN})..."
openssl genrsa -out "${SSL_DIR}/central.key" 2048 2>/dev/null

openssl req -new -key "${SSL_DIR}/central.key" \
    -out "${SSL_DIR}/central.csr" \
    -subj "/C=KE/ST=Nairobi/L=Nairobi/O=SLAID HIDS/CN=${CENTRAL_CN}"

cat > "${SSL_DIR}/central.ext" <<EXTEOF
authorityKeyIdentifier=keyid,issuer
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=@alt_names

[alt_names]
DNS.1=localhost
DNS.2=central.slaid.local
IP.1=127.0.0.1
IP.2=0.0.0.0
EXTEOF

openssl x509 -req -days "${DAYS}" -in "${SSL_DIR}/central.csr" \
    -CA "${CA_DIR}/ca.crt" -CAkey "${CA_DIR}/ca.key" \
    -CAcreateserial -out "${SSL_DIR}/central.crt" \
    -extfile "${SSL_DIR}/central.ext" 2>/dev/null

rm -f "${SSL_DIR}/central.csr" "${SSL_DIR}/central.ext"

echo "[4/4] Generating sample agent certificate (agent-001)..."
AGENT_CN="agent-001"
openssl genrsa -out "${AGENT_DIR}/agent-001.key" 2048 2>/dev/null

openssl req -new -key "${AGENT_DIR}/agent-001.key" \
    -out "${AGENT_DIR}/agent-001.csr" \
    -subj "/C=KE/ST=Nairobi/L=Nairobi/O=SLAID HIDS/CN=${AGENT_CN}"

openssl x509 -req -days "${DAYS}" -in "${AGENT_DIR}/agent-001.csr" \
    -CA "${CA_DIR}/ca.crt" -CAkey "${CA_DIR}/ca.key" \
    -CAcreateserial -out "${AGENT_DIR}/agent-001.crt" 2>/dev/null

rm -f "${AGENT_DIR}/agent-001.csr" "${CA_DIR}/ca.srl"

echo ""
echo "══════════════════════════════════════════════════"
echo "  Certificates generated successfully!"
echo "══════════════════════════════════════════════════"
echo "  CA:         ${CA_DIR}/ca.crt"
echo "  Central:    ${SSL_DIR}/central.crt + .key"
echo "  Agent-001:  ${AGENT_DIR}/agent-001.crt + .key"
echo ""
echo "  To add more agents, re-run this script with:"
echo "    AGENT_ID=agent-002 bash scripts/generate_certs.sh"
echo "══════════════════════════════════════════════════"

# If AGENT_ID is passed, generate an additional agent cert
if [[ -n "${AGENT_ID:-}" ]]; then
    echo "[BONUS] Generating agent certificate for ${AGENT_ID}..."
    openssl genrsa -out "${AGENT_DIR}/${AGENT_ID}.key" 2048 2>/dev/null
    openssl req -new -key "${AGENT_DIR}/${AGENT_ID}.key" \
        -out "${AGENT_DIR}/${AGENT_ID}.csr" \
        -subj "/C=KE/ST=Nairobi/L=Nairobi/O=SLAID HIDS/CN=${AGENT_ID}"
    openssl x509 -req -days "${DAYS}" -in "${AGENT_DIR}/${AGENT_ID}.csr" \
        -CA "${CA_DIR}/ca.crt" -CAkey "${CA_DIR}/ca.key" \
        -CAcreateserial -out "${AGENT_DIR}/${AGENT_ID}.crt" 2>/dev/null
    rm -f "${AGENT_DIR}/${AGENT_ID}.csr"
    echo "  Agent ${AGENT_ID}: ${AGENT_DIR}/${AGENT_ID}.crt + .key"
fi