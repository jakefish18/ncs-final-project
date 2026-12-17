# Network and Cyber Security — Group Project (Category 3.1 Application Security)

Exploitation and mitigation of **XXE** and **Stored XSS → SSRF → RCE** chains in containerized web applications.

| Field | Value |
|-------|-------|
| Group members | Daniil Satyaev, Insaf Garifullin, Arifzhan Narimov |
| Report | [`REPORT.pdf`](REPORT.pdf) (full PoC write-up) |
| Demo video | https://disk.yandex.ru/d/UXU_e4JVtKrIVQ |

## Contents

| Path | Purpose |
|------|---------|
| `xxe/` | Vulnerable PHP 7.4 XXE lab (Dockerfile, `process.php`, compose) + patched `process_fixed.php` |
| `xss/` | Stored XSS + SSRF lab: Node.js portal (`bot/`) + Go storage (`go/`) + patched `*_fixed.*` |
| `cnext/` | Adapted CNEXT exploit (CVE-2024-2961) for the XXE sink + README + helper scripts |
| `assets/` | Evidence screenshots used in the report |
| `docker-push.ps1` | Build + tag + push the three images to Docker Hub |

## Build & run (Docker Compose)

```bash
# XXE lab  -> http://127.0.0.1:8090
cd xxe
docker compose up -d --build

# XSS lab  -> http://app.local:3000  (portal)  +  http://storage.app.local:8000 (storage)
cd ../xss
docker compose up -d --build
```

> Before the XSS lab, add to your hosts file:
> ```
> 127.0.0.1 app.local
> 127.0.0.1 storage.app.local
> ```

## Docker Hub images

```powershell
powershell -File docker-push.ps1 -User <your-dockerhub-user>
```

This builds and pushes:
- `<user>/netsec-xxe-app`     (XXE PHP/Apache)
- `<user>/netsec-xss-storage` (Go upload microservice)
- `<user>/netsec-xss-app`     (Node.js portal + admin bot)

## CNEXT RCE (CVE-2024-2961)

See [`cnext/README.md`](cnext/README.md). Short version against a running XXE container:

```bash
python3 cnext/cnext-exploit.py -s 5 http://127.0.0.1:8090/process.php "id > /tmp/pwned.txt; hostname >> /tmp/pwned.txt"
```

The exploit depends on PHP < 8.3.7 and glibc 2.31 (the `php:7.4-apache` base image).
