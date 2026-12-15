#!/usr/bin/env sh
# Downloads the public OpenSSH sample from Loghub (He et al., https://github.com/logpai/loghub),
# 2,000 lines from a real internet-facing server. It is not committed to this repo.
set -eu
mkdir -p data
curl -fsSL -o data/OpenSSH_2k.log https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log
echo "saved data/OpenSSH_2k.log; scan it with: vigil scan data/OpenSSH_2k.log --year 2026"
