# Password login over a private VPN

This optional HTTPS gateway serves the browser UI of a full Docker installation
created with `./devard docker up` in loopback mode. It runs as a separate Compose
project on the existing `devard_outbound` network. The upstream URL remains
`https://devard.localhost`. Use a stable DNS deployment for SSO, external callbacks
and links that must resolve outside the host.

The VPN must already deliver TCP 443 to an unused port on the server's private
address. Confirm the VPN client range **as observed by the server**. If NAT hides
individual clients behind a shared source address, restrict access at the VPN
gateway as well. Do not broaden the source list to work around a failed check.

## Prepare the endpoint

Run as root in the installed release directory on Linux. Set these variables to
your own values. The example uses different client-facing and server-side IPs.

```sh
VPN_ADDRESS=10.8.0.5
SERVER_BIND=192.168.2.3
CLIENTS=10.8.0.0/24
STATE=/var/lib/devard
EDGE="$STATE/vpn-edge"
python3 -m infra.production.vpn_edge --state "$STATE" \
    --address "$VPN_ADDRESS" --bind "$SERVER_BIND" --clients "$CLIENTS"
```

Install a PEM certificate chain with the VPN address as an IP subject alternative
name and the matching key. Keep the key outside source control. The container
uses group 10001 to read these files.

```sh
install -o root -g 10001 -m 0640 /secure/server.crt "$EDGE/config/server.crt"
install -o root -g 10001 -m 0640 /secure/server.key "$EDGE/config/server.key"
openssl x509 -in "$EDGE/config/server.crt" -noout -checkip "$VPN_ADDRESS" -enddate
```

Clients need the issuing authority or a verified, explicitly trusted endpoint
certificate. The internal Devard CA is used only on the upstream connection.
Track the endpoint certificate expiry separately and renew it before expiration.

## Launch and verify

Use the Compose plugin included in the Devard executor image. The temporary CLI
container needs Docker administration rights. The running gateway has no Docker
socket and receives only the gateway configuration directory.

```sh
edge_compose() {
    docker run --rm --entrypoint docker \
        -v /var/run/docker.sock:/var/run/docker.sock \
        -v "$EDGE:$EDGE:ro" devard-executor:local \
        compose -p devard-vpn -f "$EDGE/compose.json" "$@"
}
edge_compose config --quiet
edge_compose run --rm --no-deps vpn-edge caddy validate --config /etc/edge/Caddyfile --adapter caddyfile
edge_compose up -d --no-build --force-recreate
edge_compose ps
```

From a VPN client, verify the certificate, readiness, session and password login.
An unexpected Origin should return 403 and an unexpected Host should return 421.
The gateway checks the peer address and Host before translating the exact browser
Origin to the upstream origin. Django still checks the CSRF token.

```sh
curl --noproxy '*' --cacert issuer.pem "https://$VPN_ADDRESS/health/ready"
curl --noproxy '*' --cacert issuer.pem "https://$VPN_ADDRESS/api/v1/session"
curl --noproxy '*' --cacert issuer.pem -i -H 'Origin: https://other.invalid' "https://$VPN_ADDRESS/"
curl --noproxy '*' --cacert issuer.pem -i -H 'Host: other.invalid' "https://$VPN_ADDRESS/"
```

Run `edge_compose down` to remove the gateway before retiring the installation or
its external network. Re-render the configuration and recreate the gateway after
rotating the upstream CA. The gateway has its own lifecycle and is independent
of `./devard docker stop`.
