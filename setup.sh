#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════
# SLAID HIDS — One-click setup script
# ═══════════════════════════════════════════════════════════════
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'

info()  { echo -e "${GREEN}[INFO]${NC} $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC} $*"; }
error() { echo -e "${RED}[ERROR]${NC} $*"; }

# ── 1. Check prerequisites ──
check_prereqs() {
    info "Checking prerequisites..."
    local missing=()
    command -v python3 >/dev/null 2>&1 || missing+=(python3)
    command -v pip3   >/dev/null 2>&1 || missing+=(pip3)
    command -v node   >/dev/null 2>&1 || missing+=(node)
    command -v npm    >/dev/null 2>&1 || missing+=(npm)
    command -v docker >/dev/null 2>&1 || missing+=(docker)
    command -v openssl >/dev/null 2>&1 || missing+=(openssl)

    if [[ ${#missing[@]} -gt 0 ]]; then
        error "Missing prerequisites: ${missing[*]}"
        echo "Install them with your package manager, e.g.:"
        echo "  sudo apt install python3 python3-pip nodejs npm docker.io openssl"
        exit 1
    fi
    info "All prerequisites found."
}

# ── 2. Generate secrets ──
generate_secrets() {
    if [[ -f .env ]]; then
        warn ".env already exists — skipping secret generation (edit .env manually)."
        return
    fi
    info "Generating secrets..."
    HMAC_SECRET=$(openssl rand -hex 24)
    JWT_SECRET=$(openssl rand -hex 24)
    ADMIN_PASS=$(openssl rand -base64 14)
    EXECUTOR_SECRET=$(openssl rand -hex 24)

    cat > .env <<EOF
# ═══ SLAID HIDS Environment Configuration ═══
# Generated: $(date -u +"%Y-%m-%dT%H:%M:%SZ")
# WARNING: Change these values before production use!

SLAID_HMAC_SECRET=${HMAC_SECRET}
SLAID_JWT_SECRET=${JWT_SECRET}
SLAID_ADMIN_PASSWORD=${ADMIN_PASS}
SLAID_SECURITY_PASSWORD=${ADMIN_PASS}
SLAID_EXECUTOR_HMAC_SECRET=${EXECUTOR_SECRET}
SLAID_ALLOW_MEMORY_STORE=true
SLAID_CENTRAL_HOST=0.0.0.0
SLAID_CENTRAL_PORT=8443
EOF
    info ".env created. SAVE THESE PASSWORDS:"
    warn "Admin password: ${ADMIN_PASS}"
    warn "Executor HMAC:  ${EXECUTOR_SECRET}"
}

# ── 3. Generate SSL certificates ──
generate_certs() {
    if [[ -d ssl && -f ssl/ca.crt && -f ssl/central.crt ]]; then
        warn "SSL certificates already exist — skipping."
        return
    fi
    info "Generating mTLS certificates..."
    mkdir -p ssl/agents
    bash scripts/generate_certs.sh
}

# ── 4. Install backend dependencies ──
install_backend() {
    info "Installing central engine dependencies..."
    pip3 install -r backend/central/requirements.txt --quiet

    info "Installing agent dependencies..."
    pip3 install -r backend/agent/requirements.txt --quiet

    info "Installing executor dependencies..."
    pip3 install -r backend/executor/requirements.txt --quiet
}

# ── 5. Install dashboard dependencies ──
install_dashboard() {
    info "Installing dashboard dependencies..."
    cd dashboard
    npm install --loglevel=error
    cd "$SCRIPT_DIR"
}

# ── 6. Create required directories ──
create_dirs() {
    info "Creating runtime directories..."
    mkdir -p backend/central/models/ml
    mkdir -p ssl/agents
    mkdir -p /var/lib/slaid-executor 2>/dev/null || true
}

# ── 7. Print summary ──
print_summary() {
    echo ""
    echo "══════════════════════════════════════════════════"
    echo -e "  ${GREEN}SLAID HIDS Setup Complete!${NC}"
    echo "══════════════════════════════════════════════════"
    echo ""
    echo "  Start with Docker (recommended):"
    echo "    docker compose up --build"
    echo ""
    echo "  Or start components manually:"
    echo "    cd backend/central && python3 -m central.main"
    echo "    cd backend/agent   && python3 agent.py"
    echo "    cd dashboard       && npm run dev"
    echo ""
    echo "  Default credentials:"
    echo "    Admin:     admin / (see .env SLAID_ADMIN_PASSWORD)"
    echo "    SecOps:    secops / (see .env SLAID_SECURITY_PASSWORD)"
    echo ""
    echo "  Dashboard:  http://localhost:3000"
    echo "  Central API: https://localhost:8443"
    echo "══════════════════════════════════════════════════"
}

# ── Main ──
main() {
    echo "╔══════════════════════════════════════════╗"
    echo "║       SLAID HIDS — Setup Script          ║"
    echo "╚══════════════════════════════════════════╝"
    echo ""

    check_prereqs
    create_dirs
    generate_secrets
    generate_certs
    install_backend
    install_dashboard
    print_summary
}

main "$@"