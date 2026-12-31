# Cryptographic inventory (written by the previous contractor, 2026-11-18)

Taken from configuration exports and public keys. No live connection was
observed for this list, and no private key was opened.

| Item | Where | Reachable from | Algorithm and parameters | Notes |
|---|---|---|---|---|
| Site-to-site and staff VPN | `vpn.example.invalid` | Internet | IKEv2, Diffie-Hellman group 24, AES-256-GCM | Firmware also offers groups 14, 19, 20 and 21 as settings. The branch-office peer is configured for group 24 only and is managed by a different person. |
| Bastion host key | `bastion.office.example.invalid` | Office network only | `ssh-dss` (DSA) and `ssh-ed25519` | Both host keys are offered. The server software is a supported release; `ssh-dss` was switched back on in its settings for the old laptop. |
| Administrator sign-in keys | Bastion `authorized_keys` (public halves) | Office network only | j.alvarez: `ssh-dss` and `ssh-rsa` 4096; m.osei: `ssh-rsa` 4096 | j.alvarez uses the DSA key from an old laptop. |
| Public website certificate | `www.example.invalid` | Internet | ECDSA P-256, 90-day, renews automatically | Last recorded key exchange: a hybrid of X25519 and ML-KEM-768. The certificate authority also issues P-384. |
| Firmware release-signing key | Updater in the firm's door controllers | Devices in the field | Ed25519 public key built into the updater | About eight years of field life. The updater has no way to change the key. |
| Backup archive key wrapping | Off-site backup job | Internal | RSA-3072 wrapping AES-256 data keys | Seven-year retention. |

Not known: what the VPN and the website negotiate today, and whether the
branch-office peer's firmware supports any group other than 24.
