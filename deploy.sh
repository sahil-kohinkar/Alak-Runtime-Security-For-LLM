#!/bin/bash
# Kohnex — Production Deploy Script
set -e

echo "=== Kohnex Deploy ==="

# Check .env
if [ ! -f .env.prod ]; then
    echo "ERROR: .env.prod not found. Copy .env.prod.example → .env.prod and fill in values."
    exit 1
fi

# Generate JWT secret if not set
if grep -q "generate-a-random" .env.prod; then
    JWT_SECRET=$(openssl rand -hex 32)
    sed -i "s/generate-a-random-64-char-string-here/$JWT_SECRET/" .env.prod
    echo "Generated JWT secret"
fi

# Generate SSL certs if missing
if [ ! -f certs/fullchain.pem ]; then
    mkdir -p certs
    # Try certbot for real SSL, fallback to self-signed
    if command -v certbot &>/dev/null && [ -n "$DOMAIN" ]; then
        echo "Obtaining Let's Encrypt certificate for $DOMAIN..."
        certbot certonly --standalone --non-interactive --agree-tos \
            -d "$DOMAIN" \
            --email "${ADMIN_EMAIL:-admin@example.com}" || true
        if [ -f "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" ]; then
            cp "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" certs/fullchain.pem
            cp "/etc/letsencrypt/live/$DOMAIN/privkey.pem" certs/privkey.pem
            echo "Let's Encrypt SSL certs installed"
        fi
    fi
    if [ ! -f certs/fullchain.pem ]; then
        echo "WARNING: No SSL certs found. Generating self-signed for testing."
        echo "  For production, set DOMAIN env var and install certbot:"
        echo "  apt-get install certbot && export DOMAIN=kohnex.com ADMIN_EMAIL=you@kohnex.com"
        openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
            -keyout certs/privkey.pem \
            -out certs/fullchain.pem \
            -subj "/CN=localhost"
    fi
fi

# Run database migrations
echo "Running database migrations..."
if [ -f alembic.ini ]; then
    python -m alembic upgrade head || echo "WARNING: alembic migration failed, continuing..."
fi

# Pull and build
docker compose -f docker-compose.prod.yml build

# Start
docker compose -f docker-compose.prod.yml up -d

# Wait for health
echo "Waiting for services..."
sleep 5
docker compose -f docker-compose.prod.yml ps

# Run migrations inside container if needed
docker compose -f docker-compose.prod.yml exec -T api python -m alembic upgrade head 2>/dev/null || true

echo ""
echo "=== Deploy Complete ==="
echo "Health check: curl http://localhost/health"
echo "Dashboard:    http://localhost/dashboard"
echo ""
echo "To get an API token:"
echo "  curl -X POST http://localhost/v1/auth/token?username=admin&password=<your-jwt-secret>"
