# Examples

Three worked examples showing different alert severities. Each uses the Wazuh mapper.
All examples run in dry-run mode (the default), so no containment actions are executed.

---

## 01 — Benign authentication

**Scenario**: Three successful logins from a known internal IP across two accounts
during business hours. Expected verdict: info or low severity.

```
soc-agent investigate \
  --input docs/examples/01_benign_auth/events.jsonl \
  --format jsonl \
  --source-type wazuh \
  --query "Are these logins suspicious?"
```

Expected behaviour: Tier 1 (Report). The agent should note the activity as normal
and recommend no further action.

---

## 02 — Brute-force login attempt

**Scenario**: Eight rapid failed-login events from two external IPs against the VPN
gateway, targeting multiple usernames (admin, root, sysadmin) over a 2-minute window.

```
soc-agent investigate \
  --input docs/examples/02_brute_force/events.jsonl \
  --format jsonl \
  --source-type wazuh \
  --query "Is there a brute-force attack on the VPN gateway?"
```

Expected behaviour: Tier 3 (Ask) or Tier 2 (Recommend) in dry-run. The agent
should identify credential-stuffing/password-spray behaviour and suggest blocking
the source IPs. To see a Markdown report instead of the terminal output:

```
soc-agent investigate \
  --input docs/examples/02_brute_force/events.jsonl \
  --format jsonl \
  --source-type wazuh \
  --query "Is there a brute-force attack on the VPN gateway?" \
  --output markdown
```

---

## 03 — Lateral movement

**Scenario**: Credential-dumping event on a workstation, followed immediately by
PsExec execution and remote logins to two other hosts (the domain controller and a
file server) using a service account, ending with a suspicious scheduled task.

```
soc-agent investigate \
  --input docs/examples/03_lateral_movement/events.jsonl \
  --format jsonl \
  --source-type wazuh \
  --query "Is an attacker moving laterally through the network?"
```

Expected behaviour: Tier 4 (Act) attempted, but blocked by dry-run. The agent
should produce a critical verdict citing the credential-dump and the two remote logins.

To attempt Tier 4 containment (requires an explicit target name confirmation):

```
soc-agent investigate \
  --input docs/examples/03_lateral_movement/events.jsonl \
  --format jsonl \
  --source-type wazuh \
  --query "Is an attacker moving laterally through the network?" \
  --no-dry-run \
  --target workstation-14
```

You will be prompted to type the exact target name (`workstation-14`) to confirm.
Typing anything else — including `y`, `yes`, or a partial match — aborts the action.

To get JSON output for pipeline consumption:

```
soc-agent investigate \
  --input docs/examples/03_lateral_movement/events.jsonl \
  --format jsonl \
  --source-type wazuh \
  --query "Is an attacker moving laterally through the network?" \
  --output json
```
