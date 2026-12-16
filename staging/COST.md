# Temporary protocol forwarding cost model

USD list prices for an Oregon example with Premium Tier replies to Japan. Verify the selected project and billing account before purchase. Existing VM, boot disk, primary external IP, production traffic and tunnel costs continue unchanged. No second machine, proxy, health check or DNS service is assumed.

[Google Cloud network pricing](https://cloud.google.com/vpc/network-pricing) charges protocol forwarding for the forwarding rule and inbound processing by its target instance. No additional hourly target-instance object fee is listed. A static external IPv4 assigned to a forwarding rule has no separate address fee. An idle reserved IPv4 costs $0.01/hour gross with an eligible account allowance of one hour per month. Do not add idle and attached hours for the same interval.

For the same project, count billable regional forwarding rules sharing the pricing pool, separately from global rules and separately priced products. The first five together cost $0.025/hour. Each further one costs $0.01/hour. These are incremental fixed costs for one additional rule. Estimates multiply rates by duration, before any minimum billing granularity, credits or tax. Budget a full hour for a short window pending invoice confirmation.

| Duration | No existing rules | 1–4 existing | 5+ existing | Idle address only |
|---|---:|---:|---:|---:|
| 30 minutes | 0.0125 | 0 | 0.005 | 0.005 |
| 1 hour | 0.025 | 0 | 0.01 | 0.01 |
| 4 hours | 0.10 | 0 | 0.04 | 0.04 |
| 24 hours | 0.60 | 0 | 0.24 | 0.24 |
| 30 days (720 hours) | 18.00 | 0 | 7.20 | 7.20 |

The longer intervals illustrate forgotten infrastructure. Application access ends within 30 minutes. Cloud billing continues until the resources are released.

[Oregon processing](https://cloud.google.com/load-balancing/pricing) is modeled at $0.008/GiB inbound. Regular internet ingress has no separate transfer charge. [Premium internet data transfer](https://cloud.google.com/vpc/pricing) to Japan is modeled at $0.12/GiB in the first paid tier, subject to the billing account's remaining free allowance and usage tiers. For example 10 MiB in and 1 MiB out add about $0.000195 before discounts. Add incremental tunnel traffic separately. A 300-request budget caps admitted v1 request bodies at 75 MiB. Headers, TLS, denied traffic and Portal traffic are additional. Request limits cannot guarantee a cloud bill ceiling.
