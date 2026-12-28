# Gekko toolbox

Docker image with the Kali suite (`kali-linux-headless`) plus the tools used by
Gekko. One **target-agnostic** image: targets are supplied at run time and never
baked into the image.

## Hybrid model

Use the same image in two contexts:

| Context | Where it runs | What for |
|---|---|---|
| Local analysis | a sandbox without target access | parsing, cracking (`hashcat`/`john`), RE, triage of artifacts already pulled back |
| Live target | the operator's machine | tools that touch the target network (`nmap`, `nxc`, `sqlmap`, pivoting...) |

The target is always supplied by the operator or the active workspace.

## Usage

```bash
make build                              # build gekko-toolbox:latest and :YYYYMMDD
make build-pi                           # build the optional Pi-in-toolbox image
make shell                              # interactive shell, repo mounted at /work
make run CMD='nmap -sV 192.0.2.10'      # run one tool
make versions                           # package version manifest
make save                               # export the image
```

On another machine, run `make build` or load the export:
`gunzip -c gekko-toolbox.tar.gz | docker load`.

## Tools

`kali-linux-headless` plus metasploit, netexec, impacket, bloodhound.py,
evil-winrm, responder, seclists, chisel, ligolo-ng, ffuf, feroxbuster, gobuster,
wpscan, sqlmap, hydra, nmap, john, hashcat, smbclient, ldap-utils, a pinned
`kerbrute` binary, and `medusa` (AI SAST, via pipx).

## Reproducibility

`kali-rolling` is a rolling release. The image records the build date and exact
package versions in `/opt/tool-versions.txt` (`make versions`). The Dockerfile
pins the `kerbrute` release.
