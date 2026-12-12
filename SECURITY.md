# Security

## Threat model

`selkies-cloud` is a control plane for containers/VMs on a trusted host. It is **not** a multi-tenant hypervisor boundary by itself. Use RKE2 NetworkPolicies, dedicated nodes, and separate clusters for hostile tenants.

The control plane:

- mounts/uses the Docker socket (Docker provider), which is equivalent to host root;
- can create Pods/PVCs/NetworkPolicies (RKE2 provider);
- terminates TLS for every desktop proxy;
- stores LDAP bind credentials in SQLite.

Treat the server and its data directory as sensitive infrastructure.

## Defaults

- HTTPS is on. A self-signed certificate is generated on first start.
- Session cookies are `HttpOnly; Secure; SameSite=Strict`.
- Desktop tickets are bound to `(user, instance)` and expire in 120 seconds.
- Desktop cookies are `HttpOnly; Secure; SameSite=Lax` and expire in 12 hours.
- Passwords use Argon2id.
- Local user passwords require at least 8 characters.
- API requests are authenticated by JWT (Bearer) or the session cookie.
- Admin endpoints require the `is_admin` flag, which LDAP sync can grant via the configured admin group.
- Selkies Basic Auth is injected by the proxy; the container is not asked to trust browser-supplied credentials.

## Hardening checklist

1. Set a strong `SC_ADMIN_PASSWORD`; the default is `admin`.
2. Replace the self-signed certificate with a real one:
   `SC_TLS_CERT=/data/tls/fullchain.pem`, `SC_TLS_KEY=/data/tls/privkey.pem`.
3. Firewall only the control plane port (8443) to your users; the per-desktop paths share it.
4. Keep the SQLite data directory mode `0700` and owned by the service account.
5. Put LDAP over `ldaps://` or StartTLS; do not enable `ldap_insecure` in production.
6. For ACME, keep port 80 reachable and `acme_staging=false` only after testing; never enable `acme_insecure` against public Let's Encrypt.
7. For RKE2, use `isolated` or `allowlist` network modes and a default-deny CNI policy.
8. Do not expose the Docker socket to untrusted containers.
9. Rotate `SC_JWT_SECRET` if it may have leaked; this invalidates all sessions.
10. Back up `selkies-cloud.db` and the TLS private key.
11. Review audit logs for unexpected `settings.update`, `user.create`, and `instance.*`.

## Known limitations

- No login rate limiting. Put a reverse proxy/WAF in front if the UI is internet-facing.
- LDAP bind passwords are stored unencrypted at rest in SQLite. Use filesystem permissions or an external secret manager.
- Docker egress cannot be restricted to a CIDR/port allowlist; use RKE2 for that.
- Self-signed certificates must be accepted by browsers once per host/port unless replaced.
- The web UI embeds no third-party scripts, but it is served from the control plane origin; protect that origin.
- Audit logs have no automatic retention policy.

## Reporting

Open a private security advisory in the GitHub repository rather than a public issue.