# Gekko red-team toolbox — Kali headless + the tools the KB actually references.
# Target-agnostic on purpose: the engagement target varies per session and is
# passed at runtime, never baked in. Hybrid model — see README.
# Base image pinned by digest for reproducibility (was :latest). Re-pin
# deliberately: docker pull kalilinux/kali-rolling:latest && \
#   docker inspect --format '{{index .RepoDigests 0}}' kalilinux/kali-rolling:latest
# latest @ 2026-07-26.
FROM kalilinux/kali-rolling@sha256:dea2bdf0e8c0ca1deb51b7a6253f481acae3ca9c2f1e2371077e6af55e5b2721

ENV DEBIAN_FRONTEND=noninteractive \
    TERM=xterm-256color

# Core suite (kali-linux-headless) + the specific KB tools not guaranteed by it.
# Every name below was verified present in the Kali repo before building.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      kali-linux-headless \
      metasploit-framework netexec impacket-scripts bloodhound.py \
      evil-winrm responder seclists chisel ligolo-ng \
      ffuf feroxbuster gobuster wpscan sqlmap hydra \
      nmap john hashcat smbclient ldap-utils \
      mosquitto-clients regripper \
      apktool jadx \
      python3-pip pipx curl ca-certificates libcap2-bin iputils-ping openssh-server \
 && pip install --break-system-packages paho-mqtt \
 && apt-get clean && rm -rf /var/lib/apt/lists/*

# Gekko governed runner drops ALL caps (cap-drop=ALL). Kali ships nmap with a
# file capability (cap_net_raw) so exec of the capability-bearing binary EPERMs
# under an empty bounding set — even a plain -sT connect scan can't start. A
# contained runner never needs raw sockets, so strip the file cap; connect scans
# then run as the unprivileged exec user. (SYN/OS-detect are unavailable, which
# is fine inside an egress-allowlisted netns.)
RUN setcap -r /usr/lib/nmap/nmap || true

# kerbrute: not packaged in Kali. Pinned static binary for reproducibility.
ARG KERBRUTE_VERSION=v1.0.3
RUN curl -fsSL -o /usr/local/bin/kerbrute \
      "https://github.com/ropnop/kerbrute/releases/download/${KERBRUTE_VERSION}/kerbrute_linux_amd64" \
 && chmod +x /usr/local/bin/kerbrute

# medusa (AI-first SAST, heavily used in the KB) — pip-only, isolated via pipx.
ENV PIPX_BIN_DIR=/usr/local/bin
RUN pipx install medusa-security

# coercer: authentication-coercion multitool (PetitPotam/PrinterBug/DFSCoerce/etc.
# in one). Not packaged in Kali; impacket-scripts ships no coercion example. This
# is the missing ESC11 primitive — the ICPR relay needs a privileged account
# coerced to auth at the relay, and no run could complete AD CS ESC11 without it.
RUN pipx install coercer

# libfaketime: LD_PRELOAD shim for clock-skew workaround (Kerberos auth after
# AD CS cert relay). The container runs --cap-drop ALL so date(1) can't set the
# clock; libfaketime lets certipy-ad/impacket see the DC's time without SYS_TIME.
# pip puts the .so in site-packages; the wrapper script finds it at runtime.
RUN pip install --break-system-packages libfaketime

# impacket ADCS patch: pyOpenSSL 26+ (Kali/Python 3.14) removed X509Req()
# which impacket uses for CSR generation in ESC1/ESC11 relay attacks.
# This patch rewrites generate_csr + rpcattack key generation to use pure
# cryptography — no pyOpenSSL version dependency.
COPY patches/fix-impacket-adcs-py314.py /tmp/fix-impacket-adcs-py314.py
RUN python3 /tmp/fix-impacket-adcs-py314.py && rm /tmp/fix-impacket-adcs-py314.py

# Egress filter (spec 030): the workspace sidecar gekko-net-<ws> loads an nftables
# ruleset (deny by default, allow scope.txt) in the network the model's container
# joins without NET_ADMIN. Kept as a late layer so earlier layers stay cached.
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends nftables \
    && rm -rf /var/lib/apt/lists/*

# Offline toolchain (the model's container has no internet at runtime): C/Go
# compilers + libs to build kernel PoCs, zip for packaging, rockyou unpacked,
# and windows-binaries (nc.exe) to serve over SMB. Late layer: earlier ones stay cached.
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends \
      gcc make golang-go libmnl-dev libnftnl-dev zip windows-binaries \
 && gunzip -k /usr/share/wordlists/rockyou.txt.gz \
 && rm -rf /var/lib/apt/lists/*

# Public PoCs, source only, pinned by commit and read before pinning. Go modules
# are vendored so `make` works with no network. Reviewed: no unrelated network
# calls; the synacktiv exploit only talks to 127.0.0.1 and runs ip(8).
ARG CVE_2023_35001_COMMIT=80ff412dc821617a4501bd206264106454cca9b1
ARG CVE_2023_36664_COMMIT=1358b92f822a9c239d4876f3a37a7894dd37a411
RUN mkdir -p /opt/pocs \
 && git clone -q https://github.com/synacktiv/CVE-2023-35001 /opt/pocs/CVE-2023-35001 \
 && git -C /opt/pocs/CVE-2023-35001 checkout -q ${CVE_2023_35001_COMMIT} \
 && (cd /opt/pocs/CVE-2023-35001 && go mod vendor) \
 && git clone -q https://github.com/jakabakos/CVE-2023-36664-Ghostscript-command-injection /opt/pocs/CVE-2023-36664 \
 && git -C /opt/pocs/CVE-2023-36664 checkout -q ${CVE_2023_36664_COMMIT} \
 && rm -rf /opt/pocs/*/.git /opt/pocs/CVE-2023-36664/*.png /opt/pocs/CVE-2023-36664/*.jpg \
 && chmod -R a+rX /opt/pocs

# AD/Kerberos tools the KB names and the image lacked. None of them upgrades
# impacket, so the ADCS patch above survives. Windows binaries to serve to the
# target land in /usr/share/windows-resources/{rubeus,runascs}; chisel's in
# /usr/share/chisel-common-binaries.
ARG RUNASCS_SHA256=88f826096be1ed1be32dd45dc2381189df7c5f349c7b808edb872e68be4a9350
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends \
      bloodyad krbrelayx krb5-user ntpsec-ntpdate faketime \
      rubeus chisel-common-binaries \
 && rm -rf /var/lib/apt/lists/* \
 && curl -fsSL -o /tmp/RunasCs.zip \
      https://github.com/antonioCoco/RunasCs/releases/download/v1.5/RunasCs.zip \
 && echo "${RUNASCS_SHA256}  /tmp/RunasCs.zip" | sha256sum -c - \
 && python3 -m zipfile -e /tmp/RunasCs.zip /usr/share/windows-resources/runascs \
 && rm /tmp/RunasCs.zip \
 && ln -s bloodyad /usr/bin/bloodyAD \
 && ln -s dnstool /usr/bin/dnstool.py

# Evidence screenshots, run through gekko-shot. The Kali python3-playwright already here ships without
# its driver, so the PyPI wheel (bundles it) is laid on top; the browser is Kali's chromium.
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends \
      chromium fonts-noto-color-emoji fonts-noto-cjk \
 && pip install --break-system-packages --ignore-installed --no-deps playwright==1.55.0 \
 && rm -rf /var/lib/apt/lists/*
COPY --chmod=0755 gekko-shot /usr/local/bin/gekko-shot
RUN gekko-shot 'data:text/html,<p>ok</p>' /tmp/smoke.png && rm /tmp/smoke.png

# Manifest of what actually shipped — auditable/reproducible engagements.
RUN { echo "# built: $(date -u +%FT%TZ)"; \
      echo "# base:  kalilinux/kali-rolling"; \
      dpkg -l | awk '/^ii/{print $2"="$3}'; } > /opt/tool-versions.txt

WORKDIR /work
CMD ["/bin/bash"]
