# Gekko red-team toolbox. Kali headless + KB tools, one image, two contexts:
# run here for local analysis on pulled-back artifacts; run on the operator's
# box for live-target work. The target is never baked in — pass it at runtime.
IMAGE      := gekko-toolbox
PI_IMAGE   := gekko-toolbox-pi
# PDF maintenance needs neither Git nor a toolbox image tag.
TAG        = $(shell date -u +%Y%m%d)
REPO_ROOT  = $(shell git rev-parse --show-toplevel)
RUN        = docker run --rm -it -v $(REPO_ROOT):/work -w /work $(IMAGE):latest

.PHONY: build build-pi build-pdf recover-pdf shell run vpn versions save help

build:     ## Build the image (tags :latest and :YYYYMMDD)
	docker build -t $(IMAGE):latest -t $(IMAGE):$(TAG) .

build-pi:  ## Build the pi-agent image (toolbox + pi + baked KB & operator profile)
	cp -r $(REPO_ROOT)/kb _kb && \
	  cp -r $(REPO_ROOT)/.pi/agents _agents && rm -f _agents/README.md && \
	  ( docker build -f Dockerfile.pi --build-arg BASE=$(IMAGE):latest \
	      -t $(PI_IMAGE):latest -t $(PI_IMAGE):$(TAG) . ; \
	    rc=$$? ; rm -rf _kb _agents ; exit $$rc )

build-pdf: ## Import the approved offline PDF image into the local rootless store
	/usr/bin/python3 -IB pdf/install.py install

recover-pdf: ## Recover the PDF turn interactively with all report modules stopped
	/usr/bin/python3 -IB pdf/install.py recover

shell:     ## Interactive shell with the repo mounted at /work
	$(RUN)

run:       ## Run one tool: make run CMD='nmap -sV 192.0.2.10'
	$(RUN) bash -lc '$(CMD)'

vpn:       ## Restricted VPN: shell with the .ovpn up inside the container (make vpn OVPN=~/x.ovpn)
	@test -n "$(OVPN)" || { echo "set OVPN=/path/to.ovpn"; exit 1; }
	docker run --rm -it --cap-add=NET_ADMIN --device=/dev/net/tun \
	  -v $(abspath $(OVPN)):/vpn/target.ovpn:ro -v $(REPO_ROOT):/work -w /work $(IMAGE):latest \
	  bash -c 'openvpn --config /vpn/target.ovpn --daemon --log /vpn/openvpn.log; sleep 4; \
	           ip -4 addr show tun0 | grep -q inet && echo "[+] tun0 up" || echo "[!] check /vpn/openvpn.log"; exec bash'

versions:  ## Print the shipped tool/package manifest
	docker run --rm $(IMAGE):latest cat /opt/tool-versions.txt

save:      ## Export the image to carry to the operator's machine
	docker save $(IMAGE):latest | gzip > gekko-toolbox.tar.gz

help:
	@grep -E '^[a-z][a-z-]*:.*##' $(MAKEFILE_LIST) | sed -E 's/:.*## /\t/'
