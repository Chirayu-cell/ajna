#!/usr/bin/env bash
# Download the 16 Loghub 2k-line samples used by exp_a (benign baseline).
set -euo pipefail
dir="${1:-data/loghub}"; mkdir -p "$dir"
for s in OpenSSH Linux Apache Windows Mac HDFS Hadoop Spark Zookeeper BGL HPC Thunderbird Proxifier Android HealthApp OpenStack; do
  curl -sfL -o "$dir/${s}_2k.log" "https://raw.githubusercontent.com/logpai/loghub/master/$s/${s}_2k.log"
done
echo "saved to $dir"
