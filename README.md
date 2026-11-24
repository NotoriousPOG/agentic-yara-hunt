# agentic-yara-hunt

Scan a directory, a home folder, or a container export for files left by agentic attack frameworks.

The rules in `rules/` are copied from [ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) at commit `3e80803e25cc2b6f97e752e0fce9825ad5228245`. They are MIT licensed. Their copyright stays with ThreatDefence. See `NOTICE`. A hit is a lead, not a verdict. The upstream rules are marked experimental.

## Run

Install [YARA](https://virustotal.github.io/yara/) first.

```bash
./hunt.sh tests/fixture/clean.txt
./hunt.sh tests/fixture/artex-lead.txt
./hunt.sh "$HOME" /tmp /var/www
./hunt.sh --docker
./hunt.sh --strings /tmp/layer
```

With no path, the scan covers `$HOME` and `/tmp`. Exit 0 means no hits. Exit 1 means at least one hit. Exit 2 means YARA could not run.

`--strings` prints the matching bytes. Those bytes can be file contents, so leave it off unless you need the evidence. `--docker` exports every running container to a temp directory, scans it, and deletes the export. That copy can be large.

To scan one container yourself:

```bash
mkdir -p /tmp/layer
docker export CONTAINER | tar -C /tmp/layer -xf -
./hunt.sh /tmp/layer
rm -rf /tmp/layer
```

## What a hit means

The rules look for strings from ARTEX, Cairn, PentAGI, HexStrike, CyberStrikeAI, Strix, Hermes Agent, Agent Zero, RedAmon, Xalgorix, and Pentest Swarm AI. A researcher, a student, or a copy of this repository can produce a hit. Read the rule name and the file path before treating the host as compromised.
