<p align="center">
  <img src="assets/lantana-logo.svg" alt="lantana logo" width="160" height="160">
</p>

<h1 align="center">lantana</h1>

<p align="center">
  <strong>Honeypot-as-code platform aligned with MITRE Engage.</strong><br>
  <em>Disposable dual-stack decoys, a typed Bronze/Silver/Gold datalake, and air-gapped threat intelligence.</em>
</p>

<p align="center">
  <a href="https://github.com/lopes/lantana/actions/workflows/ci.yml"><img src="https://github.com/lopes/lantana/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/lopes/lantana/actions/workflows/codeql.yml"><img src="https://github.com/lopes/lantana/actions/workflows/codeql.yml/badge.svg" alt="CodeQL"></a>
  <a href="https://github.com/lopes/lantana/releases"><img src="https://img.shields.io/github/v/release/lopes/lantana?color=b57c00" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-b57c00" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/python-3.13%2B-b57c00" alt="Python 3.13+">
  <img src="https://img.shields.io/badge/debian-13-b57c00" alt="Debian 13">
</p>

**Lantana is a honeypot-as-code platform.** Deploy IPv4/IPv6 dual-stack honeypots from an Ansible inventory, capture attacker behavior into a typed datalake, and ship intelligence as Discord briefs, STIX bundles, and an air-gapped Vigil dashboard. Aligned with [MITRE Engage](https://engage.mitre.org/) — honeypots are treated as disposable infrastructure that gets rotated and reshaped as narratives evolve.

The platform covers the full lifecycle: controlled exposure → structured ingestion → enrichment → analysis → intelligence output. Designed for disposability, policy-driven deployment, and strict blast-radius containment.

> [!tip]
> [Lantana camara](https://en.wikipedia.org/wiki/Lantana_camara) is a plant that attracts insects with its colorful flowers — much like a honeypot attracts attackers with its deliberately vulnerable services. It's invasive, resilient, and thrives in hostile environments.

---

## Architecture at a Glance

<p align="center">
  <img src="assets/architecture-overview.svg" alt="Lantana Zoned Honeypot Architecture, One-Way Vector Ingest, Collector Datalake Pipeline, and Intelligence Outputs" width="820">
</p>

Lantana separates **Exposure & Decoys** (Honeywall + rootless, zero-egress `stigma` sensors) from the **Collector** (`nectar` Bronze → Silver → Gold Polars pipeline) across a strict one-way Vector ingest boundary, producing three intelligence surfaces: the air-gapped **Vigil Intel Console**, **STIX 2.1 & Gold Parquet tables**, and opt-in **Discord briefs**. See [docs/architecture.md](docs/architecture.md) for the full zoned topology and OPSEC invariants.

---

## Platform Preview

<p align="center">
  <table>
    <tr>
      <td align="center">
        <img src="assets/lantana-screenshot-dashboard-overview.png" alt="Vigil console — Overview view" width="480">
        <br><sub>Vigil console — Overview</sub>
      </td>
      <td align="center">
        <img src="assets/lantana-screenshot-dashboard-attackers.png" alt="Vigil console — Attackers and Geographic Origins view" width="480">
        <br><sub>Vigil console — Attackers &amp; Geographic Origins</sub>
      </td>
    </tr>
  </table>
</p>

<details>
<summary>More screenshots</summary>

<p align="center">
  <table>
    <tr>
      <td align="center">
        <img src="assets/lantana-screenshot-dashboard-behavior.png" alt="Vigil console — Behavior, Campaigns, and IDS Findings view" width="380">
        <br><sub>Vigil console — Behavior &amp; IDS Findings</sub>
      </td>
      <td align="center">
        <img src="assets/lantana-screenshot-dashboard-intel.png" alt="Vigil console — Intel and STIX 2.1 Export view" width="380">
        <br><sub>Vigil console — Intel &amp; STIX Export</sub>
      </td>
    </tr>
    <tr>
      <td align="center">
        <img src="assets/lantana-screenshot-dashboard-health.png" alt="Vigil console — System Health view" width="380">
        <br><sub>Vigil console — System Health</sub>
      </td>
      <td align="center">
        <img src="assets/lantana-screenshot-report-header.png" alt="Discord report — embed header" width="380">
        <br><sub>Report — Discord embed header</sub>
      </td>
    </tr>
    <tr>
      <td align="center">
        <img src="assets/lantana-screenshot-report-keymetrics.png" alt="Discord report — key metrics section" width="380">
        <br><sub>Report — key metrics</sub>
      </td>
      <td align="center">
        <img src="assets/lantana-screenshot-discord-notifications.png" alt="Discord daily intelligence brief" width="380">
        <br><sub>Discord daily intelligence brief</sub>
      </td>
    </tr>
  </table>
</p>

</details>

---

## Quick Start

### 1. Clone and provision

```bash
git clone https://github.com/lopes/lantana.git
cd lantana
```

Provision a [Debian 13](https://www.debian.org/) host (VM or bare metal). Terraform support for Proxmox is available under `infra/terraform/environments/proxmox/`.

### 2. Create an operation

```bash
cd config/ansible
cp -r inventories/op_single inventories/op_myop
```

Customize `inventory.yml`, `main.yml`, `network.yml`, `narrative.yml`, and `reporting.yml` under `inventories/op_myop/group_vars/all/`. See the [setup guide](docs/setup.md) for an annotated walkthrough of each file. Create the encrypted vault:

```bash
ansible-vault create inventories/op_myop/group_vars/all/vault.yml
```

### 3. Deploy

```bash
ansible-playbook -i inventories/op_myop/inventory.yml playbooks/deploy_single.yml --ask-vault-pass
ansible-playbook -i inventories/op_myop/inventory.yml playbooks/deploy_honeypots.yml --ask-vault-pass
```

### 4. Validate

```bash
ansible-playbook -i inventories/op_myop/inventory.yml tests/validate-single-node.yml -vvv --ask-vault-pass
```

---

## Rules of Engagement

Lantana is designed to operate safely in hostile environments and assumes that sensor hosts will eventually be compromised. To ensure ethical, legal, and operational safety, the platform enforces these rules at both architectural and operational levels:

1. **No offensive use.** Honeypots must never be used as offensive infrastructure. The honeywall zone enforces outbound restrictions by default — compromised hosts cannot scan, attack, or otherwise harm third parties. Egress allowances must be explicit and narrowly scoped.
2. **Assume disposability.** No secrets, credentials, production access, or sensitive systems on sensor hosts. Any compromise is total. Rebuilds are routine, not exceptional.
3. **No entrapment.** Honeypots must not target specific individuals or organizations without explicit legal authorization. Lantana is broad-spectrum research, not targeted intelligence collection.
4. **Respect privacy.** Captured data must be handled, stored, and processed according to applicable policies, regulations, and ethical standards.
5. **Align with operational goals.** Narratives, exposure profiles, and sensor configurations must answer specific questions. Sensor rotation and topology shifts are part of the lifecycle, not ad hoc events.
6. **No infrastructure disclosure.** Real operator-identifying values (WAN IPs, hostnames, domains, ASNs, SSH host fingerprints) must never appear in any artifact leaving the operator's control — that includes Discord reports, STIX bundles, this repository, commits, talks, screenshots. Real values live only inside each operation's untracked or vault-encrypted inventory. Examples in tracked files use RFC 5737 / 3849 / 2606 / 5398 documentation ranges.

---

## Project Structure

```
lantana/
  .agents/            # Agent skills (deploy-sensors, verify-pipeline, scaffold-narrative)
  assets/             # Brand logo, architecture overview diagram, dashboard and report screenshots
  config/ansible/     # Ansible roles, playbooks, inventories, validation playbooks
  containers/         # Self-owned pinned Cowrie and Dionaea container images
  docs/               # Full documentation
  infra/terraform/    # Terraform host provisioning (Proxmox)
  pipeline/           # Python data pipeline (enrichment, OCSF, Vigil dashboard, reports, STIX)
  scripts/            # Operational scripts (bootstrap, backup, probes, dashboard)
```

---

## Documentation

| Document | Description |
|---|---|
| [Architecture](docs/architecture.md) | Zoned model, deployment modes, network topology, tech stack |
| [Setup Guide](docs/setup.md) | First-deploy walkthrough: prepare server, clone an operation, vault, narrative, deploy honeypots |
| [Pipeline](docs/pipeline.md) | Data pipeline: bronze/silver/gold datalake, OCSF normalization, enrichment, reports, STIX |
| [Integrations](docs/integrations.md) | Third-party threat-intel providers: endpoints, auth, rate limits, field extraction, live-probe workflow |
| [Validation](docs/validation.md) | Post-deploy verification: protocol smoke tests + day-by-day pipeline/report/dashboard checks |
| [Risk Scoring](docs/risk-scoring.md) | Composite + per-provider risk score formula, RIOT short-circuit, decomposition |
| [Honeypots](docs/honeypots.md) | Cowrie + Dionaea: self-owned GHCR images, non-root Quadlet model, per-service catalog, persona drift notes |
| [Troubleshooting](docs/troubleshooting.md) | Common issues and fixes (Dionaea startup, nftables, Vector pipeline) |
| [Glossary](docs/glossary.md) | Terminology and definitions |

---

## Design Decisions

Lantana intentionally avoids Kubernetes (honeypots are disposable, not HA), SIEM-first architectures (research honeypot data benefits from batch analytics over real-time alerting), and monolithic stacks like T-Pot (Lantana is composable — infrastructure, policy, sensors, and narratives evolve independently).

For the full rationale, see [docs/architecture.md](docs/architecture.md).

---

## Governance & Development

- **[AGENTS.md](AGENTS.md)** — Architecture map, OPSEC and pipeline invariants, verification commands, and agent workflow rules.
- **[CONTRIBUTING.md](CONTRIBUTING.md)** — Local environment setup, CI standards (`pytest`, `ruff`, `mypy --strict`, `ansible-lint`, `shellcheck`, `terraform`), and PR guidelines.
- **[SECURITY.md](SECURITY.md)** — Supported versions, OPSEC vulnerability scope, and Private Vulnerability Reporting channel.
- **[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)** — Contributor Covenant v2.1 participation standards.

---

## Roadmap

Planned future work beyond v1.5:

- [ ] **Multi-day slow-burn detection — proper version.** The v1.0.0 multi-day progression gold table was retired (it OOM'd the 7.6 GB collector at a 7-day silver lookback). The dashboard's Multi-Day Persistence section now derives a multi-day flag from daily `behavioral_progression` gold across the selected window — cheap, but lossy: it can't see the silver-only per-stage timestamps the old logic used (e.g. day of first credential attempt vs day of first interactive command), so "Multi-Day IPs" is a permissive proxy for slow-burn behaviour rather than a stage-progression signal. A proper rewrite would either (a) compute per-day per-stage timestamps at silver→gold time and store them in the daily `behavioral_progression` partition, then aggregate at the dashboard, or (b) stream the multiday computation per-day to avoid the silver concat. Either approach keeps the slow-burn detection lossless without the OOM risk.

---

## License

This project is licensed under the [MIT License](LICENSE).
