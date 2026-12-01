# Run the demo in GitHub Codespaces

[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/tranlynhathao/CSC15002-Database-Security-Stored-Procedure?ref=security-hardening)

The codespace is an x86-64 Linux machine (2 cores, 8 GB) in your own GitHub account. It runs the same Docker Compose deployment as a local machine, so SQL Server runs natively. Nothing is hosted by the repository owner, and usage counts against your account's Codespaces quota.

## Steps

1. Open the badge above and create the codespace. `.devcontainer/post-create.sh` installs `jq`, `xxd` and a checksum-verified `gitleaks`, then runs `scripts/dev-setup.sh`. That script generates random secrets, a development CA, TLS certificates and the record-signing key, all for this codespace only.
2. In the terminal:
   ```bash
   docker compose up -d --build        # first start builds the app image and pulls SQL Server
   docker compose ps                   # db healthy, db-migrate exited (0), app running
   ```
3. Open the **Ports** tab and open port **8443** ("Grade Manager (HTTPS)").
4. Sign in as `admin`. The password is in `deploy/secrets/bootstrap_admin_password` (`cat` it in the terminal).
5. Optional: run the scripted demonstrations and the ledger digest check:
   ```bash
   security/demo/demo.sh
   scripts/ledger-digest.sh generate && scripts/ledger-digest.sh verify
   ```

## Security notes

- Leave the forwarded port's visibility **Private** (the default). Only you, signed in to GitHub, can reach it. Do not make it public: the administrator password is the only credential.
- All data is synthetic. Do not enter real personal or academic records.
- The browser reaches the application through the Codespaces HTTPS proxy. The application's own TLS certificate comes from a development CA generated inside the codespace.
- Stop or delete the codespace when you are done (`gh codespace delete`, or from github.com/codespaces). Its secrets exist only inside it.
