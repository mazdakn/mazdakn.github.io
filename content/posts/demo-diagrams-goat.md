---
title: "[Diagram Demo: GoAT] The Architecture of Modern Firewalls"
date: 2026-12-12T10:02:00-07:00
draft: true
tags: ["firewall", "networking", "security", "microsegmentation", "ebpf", "diagram-demo"]
---

*Diagram demo copy using **Hugo GoAT** (` ```goat `). Built into Hugo—compiles ASCII directly to inline SVG at build time with zero JS.*

For decades, firewall architecture was synonymous with network topology. You placed a dedicated appliance at the boundary between "inside" and "outside," gave it a list of IP addresses and ports, and forced all traffic to cross that choke point. If a packet was already inside the perimeter, it was mostly trusted.

Cloud infrastructure, containers, and microservices broke almost every assumption behind that design. Workloads spin up and vanish in seconds, IP addresses are recycled constantly, and the vast majority of traffic now moves *east-west* between services rather than *north-south* across a perimeter.

Modern firewalls—across cloud VPCs, Kubernetes CNI engines, host-based microsegmentation platforms, and service meshes—are not simply virtualized copies of legacy appliances. They represent a fundamentally different architecture, built around **workload identity, declarative intent, and distributed enforcement**.

```goat
    Legacy Perimeter Firewall                     Modern Distributed Firewall
+-------------------------------+       +---------------------------------------------+
|                               |       |     +---------------------------------+     |
|          +----------+         |       |     |    Control Plane (API / Git)    |     |
|          | Internet |         |       |     | Declarative policy + inventory  |     |
|          +----+-----+         |       |     +---------+-------------+---------+     |
|               |               |       |               |  Reconcile  |               |
|               v               |       |               v             v               |
|     +-------------------+     |       |     +---------------+ +---------------+     |
|     |    Single Box     |     |       |     |  Host / NIC   | |  Host / NIC   |     |
|     | IP/Port - Static  |     |       |     |  Data Plane   | |  Data Plane   |     |
|     +----+---------+----+     |       |     |  (eBPF / OVS) | |  (eBPF / OVS) |     |
|          |         |          |       |     +-------+-------+ +-------+-------+     |
|          v         v          |       |             |                 |             |
|     +-------+   +-------+     |       |             v                 v             |
|     | App A |<->| App B |     |       |         +-------+         +-------+         |
|     +-------+   +-------+     |       |         | App A |<---X--->| App B |         |
|         (trusted LAN)         |       |         +-------+         +-------+         |
|                               |       |             (microsegmented edge)           |
+-------------------------------+       +---------------------------------------------+
```

Four architectural shifts define how modern firewalls work—and the new engineering trade-offs they introduce.

## 1. Distributed Enforcement Points vs. Single Chokepoints

The most visible shift is *where* packets are filtered.

In a traditional perimeter model, enforcement happens at a handful of centralized gateways. That worked when network boundaries matched trust boundaries, but it collapses in modern environments for three reasons:

* **East-west blindness:** Once an attacker compromises a single workload inside the perimeter, a central gateway sees nothing as they move laterally between internal services.
* **Hairpinning and bottlenecks:** Routing every service-to-service flow through a central firewall appliance adds latency, burns bandwidth, and turns the firewall into a high-impact single point of failure.
* **Elastic scale:** Central appliances scale vertically (bigger hardware) and struggle to keep pace with auto-scaling fleets.

Modern firewalls invert this by pushing enforcement directly to the edge—onto every host kernel, hypervisor vSwitch, container network interface, or SmartNIC/DPU. Every workload carries its own local policy boundary, making **microsegmentation** practical at scale without forcing traffic through a central choke point.

### The Trade-Off: Control Plane vs. Data Plane

Distributed enforcement eliminates the central data-plane bottleneck, but it introduces a classic distributed-systems problem: **eventual consistency**.

A single firewall appliance has one state table and atomic rule updates. A distributed firewall splits into a centralized **control plane** (which holds desired policy and workload state) and thousands of local **data planes** (which enforce rules on packets). Every policy change or newly launched workload must be fanned out and programmed across nodes continuously. Modern firewall architecture therefore spends just as much engineering effort on fast, reliable state synchronization—avoiding stale rules, partial rollouts, and race conditions during workload startup—as it does on packet filtering itself.

## 2. Declarative Intent vs. Imperative Packet Pipelines

Traditional host and network firewalls expose low-level, imperative rule pipelines. In tools like `iptables` or `nftables`, operators explicitly wire together tables, netfilter hooks, custom chains, jump targets, NAT rules, and connection-tracking states. The firewall does exactly what you tell it to do, in the exact order you wrote it—which also means one misplaced rule or missing `RETURN` can silently break unrelated traffic.

Modern firewalls separate **what users author** from **what the kernel executes**. Rather than programming packet-traversal logic, users declare high-level intent (*"the checkout service may talk to the payments database on port 5432"*), stored in version-controlled APIs or Git. The control plane compiles that intent into whatever low-level mechanism the data plane uses underneath—whether `nftables`, eBPF programs, Open vSwitch flows, or hardware ASIC tables.

### The Simplicity Spectrum: Flat Allow-Lists vs. Layered Guardrails

To make microsegmentation safe for application developers—not just network engineers—many modern firewall APIs deliberately simplify the user-facing model even further:

* **Flat and order-independent:** Rules are strictly additive, so engineers do not have to reason about where a rule sits in a global chain.
* **Allow-only (no explicit `DROP`):** Isolation is implicit—anything not explicitly permitted is denied.

Systems like AWS Security Groups and standard Kubernetes `NetworkPolicy` take this approach because it lowers the blast radius of developer self-service: one team can open the ports their service needs without rewriting global rule order.

Of course, simplicity has a ceiling. Once an organization needs un-overrideable security guardrails (*"block this egress globally, regardless of what an app team allows"*), a purely flat, allow-only model is no longer enough. That is why enterprise-scale platforms evolve toward **declarative [tiered policies](kubernetes-tiered-network-policy.md)**—reintroducing explicit `Deny`, `Pass`, and precedence layers while keeping the policy model declarative and cleanly separated from raw `iptables`-style packet pipelines.

## 3. Identity Abstractions vs. Static IP Addresses

In static data centers, an IP address doubled as a workload's identity: `10.12.4.18` was always the billing database. In cloud and container environments, an IP is only a temporary lease. Autoscaling, rolling deployments, and pod rescheduling churn IPs continuously, turning IP-based firewall rules into a maintenance nightmare—and a security risk whenever an old IP is reassigned to an unrelated workload.

Modern firewalls introduce an abstraction layer so policies target *what a workload is* rather than *where it currently lives*:

* **Selectors, labels, and tags:** Rules match dynamic attributes (`env=prod`, `app=api`, or cloud security-group membership) rather than hardcoded CIDRs.
* **Named ports:** Policies reference logical port names (`https`, `metrics`) instead of duplicating raw port numbers across dozens of manifests.
* **DNS / FQDN-aware egress:** External SaaS and cloud APIs sit behind rotating CDN IPs where static IP allow-lists break constantly. Modern firewalls resolve and track allowed FQDNs dynamically.
* **Cryptographic workload identity and L7 context:** Where L3/L4 filtering is too coarse, modern architectures bind policy to cryptographic identities (such as SPIFFE/mTLS certificates) and application-layer attributes like HTTP methods, paths, or gRPC services.

### What Abstractions Demand Under the Hood

Abstractions do not magically disappear at the NIC—packets on the wire still carry IP addresses, ports, and protocol headers (or TLS handshakes). Supporting selectors therefore requires two architectural mechanisms:

1. **A continuous reconciliation loop:** The control plane watches the cloud or orchestrator inventory in real time. Whenever a workload starts, stops, or changes labels, the controller recomputes the affected IP sets or identity maps and pushes incremental updates to every relevant enforcement point.
2. **A stronger trust boundary for metadata:** Selector-based security is only as trustworthy as the access controls protecting those selectors. If an unprivileged user can freely attach `role=database-admin` to a workload, label-based rules can be bypassed. Strong RBAC on metadata—or moving to attested cryptographic identities—becomes part of the firewall's security model.

## 4. Built for Scale: Data-Plane Lookups and Distributed Observability

Two quieter architectural changes make distributed, identity-driven firewalls viable in production:

### From Linear Chains to Indexed Lookups

Legacy firewalls commonly evaluated rules by walking a linear list (`O(n)`). Walking 200 static subnet rules per packet is cheap; walking 20,000 dynamically expanded endpoint rules on every host is not.

Modern data planes compile declarative policies into **indexed data structures**—hash maps, longest-prefix-match (LPM) tries, and dynamic sets in `nftables`, eBPF/XDP maps, or SmartNIC/DPU hardware tables. Lookup cost stays roughly constant (`O(1)` or `O(log n)`) even as endpoint counts grow by orders of magnitude, and programmable data planes like eBPF/XDP also make it possible to optimize specialized paths—such as [bypassing connection tracking](calico-untracked-policy.md) for high-volume stateless traffic where stateful tracking becomes a bottleneck.

### Observability as a First-Class Component

With a single perimeter firewall, debugging meant SSHing into one box and running `tcpdump` or reading one syslog stream. With distributed enforcement and ephemeral IPs, raw packet captures are nearly useless: seeing a dropped packet from `10.244.3.91` tells you nothing ten minutes later when that IP belongs to a different container.

Modern firewall architectures treat **identity-enriched observability** as a core component, not an afterthought. Each local data plane exports flow telemetry enriched with workload metadata (service name, labels, namespace/account) and the exact **policy verdict**—identifying *which* rule allowed or dropped the flow. Without that attribution layer, distributed microsegmentation quickly becomes undebuggable.

## Summary

Modern firewalls are defined less by a specific product or kernel hook and more by a clean break from topology-bound design:

| Dimension | Legacy Firewall | Modern Firewall |
| :--- | :--- | :--- |
| **Enforcement point** | Centralized perimeter chokepoint | Distributed across every host, vSwitch, or NIC |
| **State & updates** | Single box, imperative CLI/GUI edits | Control/data plane split, continuous declarative reconciliation |
| **Policy model** | Imperative packet pipelines (`iptables`-style chains) | Declarative intent (flat allow-lists, layered with tiers when needed) |
| **Targeting** | Static IPs, CIDRs, and raw port numbers | Labels/selectors, named ports, FQDNs, and cryptographic identity |
| **Data-plane lookup** | Linear rule traversal (`O(n)`) | Hash maps, LPM tries, indexed sets (eBPF, `nftables` sets, offload) |
| **Observability** | Central packet logs tied to IPs | Distributed flow logs enriched with workload identity and policy verdicts |

By moving enforcement to the edge, expressing rules declaratively, and targeting workload identity instead of network addresses, modern firewalls align security with how cloud infrastructure actually runs—trading central bottlenecks for the far more interesting engineering problem of building fast, consistent, observable distributed policy engines.
