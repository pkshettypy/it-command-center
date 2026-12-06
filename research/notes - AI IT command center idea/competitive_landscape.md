# Competitive Landscape: AI-Powered "IT Command Center" (as of Dec 2026)

Research date: 2026-12-05. About 28 search and fetch calls. Several vendors on the requested list could not be verified within the budget; they are listed under Gaps rather than described from memory.

## Comparison table (verified items cited in the sections below)

| Vendor | Category | What it covers toward "see + control everything" | AI agent capability (2025-26) | Pricing signal | Key strength | Key weakness / gap |
|---|---|---|---|---|---|---|
| ServiceNow (+Moveworks, +Armis, +Veza) | Platform incumbent | ITSM, CMDB, ITAM, SecOps; Armis adds asset visibility and cyber exposure; Veza adds identity governance | AI Agents, AI Control Tower, Context Engine (preview), Moveworks "AI-native front door" | AI add-ons (Pro Plus / Enterprise Plus) eliminated in Apr 2026. AI is bundled into every product, with consumption meters for "assists". No list prices published | Broadest scope; enterprise system of record; buying the missing pieces | Heavy implementation; CIO.com says the AI Control Tower gives a "hazy view of spend"; startups (Serval) report rip-and-replace wins |
| Salesforce Agentforce IT Service | Platform challenger | ITSM with a "conversational CMDB" | Slack- and Teams-first autonomous agents | Not disclosed in the release | Slack-native; fast deployment; 180+ orgs in about 4 months | New and unproven at depth; no asset or endpoint control layer |
| Freshworks Freshservice (+Device42, +Torii pending) | Mid-market ITSM | ITSM + ITAM/discovery (Device42) + SaaS and AI spend governance (Torii) | Freddy AI Agent, Copilot, Agent Studio (launched May 2026) | $19/$49/$99 per agent per month (annual); Copilot $29; AI Agent metered per session | Mid-market price point; assembling an "IT command center" by acquisition | AI Agent is Enterprise-only; pricing opaque after the promo ends 12/31/2026 |
| Atlassian JSM + Rovo | Platform incumbent (dev-centric) | ITSM, plus Compass and the developer context | Rovo agents | Rovo bundled into Premium and Enterprise (2025); $5/user/mo for others | Dev and IT on one graph | Weak device, endpoint and SaaS-spend control (not verified in depth) |
| Microsoft (Intune, Entra, Defender, Purview + Security Copilot) | Platform incumbent | Endpoints, identity, security, data | Security Copilot agents in Intune, Entra, Defender, Purview, included with M365 E5 | 400 SCUs/month per 1,000 E5 users (cap 10k); $6/SCU overage | Already owns devices and identity in M365 shops | Microsoft-centric; no SaaS spend or multi-cloud asset view |
| Axonius | Asset visibility | Cyber asset inventory, exposures, cyber-physical (OT/IoT via Cynerio) | AI-recommended remediation actions (GA July 2026); "Verified Assets" data trust layer | Not found | Data aggregation across hundreds of adapters; >$200M ARR (company PR) | Security-buyer focus; recommends rather than acts autonomously |
| BetterCloud (CoreStack) | SaaS management | SaaS ops, now merged with cloud and AI governance | Positioned as an "Agentic Governance OS" | Not found | Cloud + SaaS + AI spend in one entity | Integration risk; HFS calls the deal response to a "siloed" market |
| Torii (to Freshworks) | SaaS management | Apps, AI spend down to the token, licenses, access | Workflow automation | n/a | AI cost attribution | Being absorbed into an ITSM suite |
| Serval | AI-native agent startup | IT help desk automation, expanding to HR, finance, legal | Agents build automations from plain-language descriptions; "Catalyst" mines tickets for automations | Not public | $3B valuation; ARR doubling every quarter (company claim); Fortune 20 wins | Workflow and ticket layer; not an asset or spend system of record |
| Atomicwork | AI-native ITSM | AI-native service management | Agentic ITSM | Not found | Khosla-backed, $25M Series A (Jan 2025) | Smaller scale |
| Ravenna / Console / Siit | AI-native, Slack-first help desks | Internal help desk in Slack | AI triage and resolution | Not found | Mid-market and growth-company focus | Seed stage; narrow scope |
| Resolve AI / Traversal | AI SRE | Production incident investigation | Autonomous root cause analysis and remediation recommendations | n/a | Unicorns; Traversal revenue grew more than 9x | Engineering-ops only; benchmark shows low frontier-model accuracy |
| Port | Developer portal / internal platform | Software catalog, now "agentic engineering platform" | AI agents on top of the catalog | n/a | $100M Series C at $800M | Engineering-focused, not IT assets or spend |

## Platform incumbents: coverage, AI agents shipped 2025-2026, pricing

### Takeaway
ServiceNow is assembling the closest thing to a full "IT command center" through acquisitions: Moveworks (front door), Armis (asset visibility and cyber exposure), Veza (identity), plus AI Control Tower and Context Engine. In April 2026 it dropped separate AI add-on SKUs in favour of bundled AI with consumption metering. Salesforce, Freshworks and Microsoft are each pushing agentic capabilities into their own installed base.

### Cited Findings
- ServiceNow completed its Moveworks acquisition (announced Dec 15, 2025). Moveworks' AI Assistant, enterprise search and Reasoning Engine are being integrated into the ServiceNow AI Platform as an "AI-native front door" for employees. About 250 joint customers; 5.5M employee users; customers include Siemens, Toyota and Unilever. — [Nasdaq/ServiceNow PR](https://www.nasdaq.com/press-release/servicenow-completes-acquisition-moveworks-2025-12-15); [ServiceNow newsroom](https://newsroom.servicenow.com/press-releases/details/2025/ServiceNow-completes-acquisition-of-Moveworks/default.aspx)
- The Moveworks deal value is cited as $2.85B and Armis at $7.75B. — [Constellation Research](https://www.constellationr.com/insights/news/servicenow-ends-ai-add-adds-context-engine-aims-scale-now-platform-usage)
- ServiceNow completed the $7.75B Armis acquisition in 2026, framed as "closing the gap between asset visibility and cyber risk". The Business Wire release is dated around April 19, 2026. — [ServiceNow investor PR](https://investor.servicenow.com/news/news-details/2026/ServiceNow-completes-Armis-acquisition-closing-the-gap-between-asset-visibility-and-cyber-risk/default.aspx); [ITPro](https://www.itpro.com/business/acquisition/servicenow-wraps-up-usd7-75-billion-armis-acquisition); [Business Wire](https://www.businesswire.com/news/home/20260419639334/en/)
- In April 2026, ServiceNow eliminated AI add-ons. Previously, Pro Plus and Enterprise Plus were per-seat premium AI add-ons. AI, data connectivity, workflows and governance are now included in every product, with consumption pricing for AI "assists". Analysts expect base license prices to rise. — [Constellation Research, Apr 9 2026](https://www.constellationr.com/insights/news/servicenow-ends-ai-add-adds-context-engine-aims-scale-now-platform-usage)
- ServiceNow's Context Engine (in preview) connects relationships, policy and the decision history of AI agents. It integrates Veza (identity governance), Pyramid Analytics and data.world. ServiceNow also claims it can ingest external data into the CMDB in 30 days. Build Agent skills work from Claude Code, Codex, Cursor and similar tools. — [Constellation Research](https://www.constellationr.com/insights/news/servicenow-ends-ai-add-adds-context-engine-aims-scale-now-platform-usage)
- CIO.com reported that ServiceNow's AI Control Tower "offers hazy view of spend". — [CIO.com](https://www.cio.com/article/4169954/servicenows-ai-control-tower-offers-hazy-view-of-spend.html) (headline only; not fetched)
- Salesforce Agentforce IT Service: more than 180 organizations selected it about four months after GA (press release Feb 26, 2026). It is "Slack-first, Teams-ready", with a conversational CMDB native to the Salesforce Platform. Sunrun is replacing its legacy ITSM, and CoolSys is replacing a "legacy ServiceNow implementation". No pricing is disclosed in the release. — [Salesforce IR](https://investor.salesforce.com/news/news-details/2026/Salesforce-Targets-the-ITSM-Status-Quo-180-Organizations-Replace-Legacy-Support-Tools-with-Agentforce-IT-Service/default.aspx); launch Oct 2025 per [Bloomberg](https://www.bloomberg.com/news/articles/2025-10-09/salesforce-unveils-it-product-deepening-servicenow-rivalry); pricing page exists at [salesforce.com](https://salesforce.com/service/it-service-management/pricing) (not fetched)
- Microsoft: starting Nov 18, 2025, M365 E5 customers get Security Copilot with 400 SCUs/month per 1,000 users (cap 10,000), plus agents in Defender, Purview, Entra and Intune at no extra cost. Overage will be $6 per SCU, pay-as-you-go. — [Microsoft Security blog](https://www.microsoft.com/security/blog/2025/11/18/agents-built-into-your-workflow-get-security-copilot-with-microsoft-365-e5/)
- Freshservice pricing: Starter $19, Growth $49, Pro $99 per agent per month on annual billing; Enterprise is custom. The Freddy AI Agent (Classic) is Enterprise-only and metered per session (1,200 sessions/year per Enterprise license). Copilot is $29 per agent per month. Agent Studio launched May 14, 2026 and is free until Dec 31, 2026. — [eesel.ai (competitor blog; verify against vendor)](https://www.eesel.ai/en/blog/freshservice-freddy-ai-pricing); [Freshservice FAQ](https://support.freshservice.com/support/solutions/articles/50000010651-freddy-ai-agent-pricing-faqs)
- Freshworks agreed to acquire Torii on Oct 12, 2026, with close expected in its fiscal Q4 2026. The goal is to make Freshservice the "system of record for AI spend governance". The deal follows the 2024 Device42 acquisition. Torii tracks AI consumption "down to the token", with chargeback and forecasting. Named competitors: ServiceNow and Flexera. — [Futurum](https://futurumgroup.com/insights/freshworks-to-acquire-torii-extending-freshservice-to-ai-spend-governance/)
- Atlassian (Apr 2025): Rovo was bundled into Premium and Enterprise cloud, and later Standard; others pay $5/user/month (down from $20–24). Cloud prices rose 5–18%. Atlassian has since moved to usage-based Rovo credits. — [TechTarget](https://www.techtarget.com/it-infrastructure/news/366622263/Atlassian-Rovo-pricing-shifts-amid-industry-AI-struggles); [Atlassian Rovo credits doc](https://support.atlassian.com/organization-administration/docs/usage-limits-in-atlassian-intelligence/); [Atlassian Service Collection](https://www.atlassian.com/licensing/service-collection) (latter two not fetched)

### Inferences
- Incumbents are converging on the same "command center" thesis (assets + identity + security + spend + agents) through M&A: ServiceNow (Armis, Veza, Moveworks) and Freshworks (Device42, Torii). A new entrant pitching "see and control everything" competes head-on with these well-funded roadmaps at the enterprise tier.
- Pricing is shifting from per-seat AI add-ons to bundled AI plus consumption meters (ServiceNow assists, Microsoft SCUs, Freshworks sessions, Atlassian credits). Buyers complain about unpredictable AI cost, which is an opening for transparent pricing.

### Gaps
- BMC Helix, Ivanti and ManageEngine/Zoho agentic features and pricing were not researched within the budget.
- I found no current ServiceNow list prices; it does not publish them.
- Atlassian Compass and Service Collection details were not verified.

## Asset, visibility and SaaS-management tools

### Takeaway
The standalone asset and SaaS-management category is consolidating fast. Torii is going to Freshworks, BetterCloud to CoreStack, and Armis to ServiceNow. Axonius is the scaled independent, and it frames its value as trusted asset data for AI agents rather than as the agent itself.

### Cited Findings
- Axonius surpassed $200M ARR and appointed Joe Diamond as CEO. — [Axonius PR](https://www.axonius.com/newsroom/press-release/axonius-surpasses-200m-arr-appoints-joe-diamond-ceo) (title only; not fetched). Last priced round was $200M at a flat $2.6B valuation (Mar 2024). — [TechCrunch](https://techcrunch.com/2024/03/05/axonius-a-specialist-in-cyber-asset-managment-secures-200m-at-a-flat-2-6b-valuation)
- Axonius Adapt 2026 (Apr 15, 2026) announced three things: AI-recommended remediation actions in Exposures (GA July 2026); Cyber-Physical Assets for OT/IoT, built on its 2025 Cynerio acquisition; and "Verified Assets", which flags duplicate, ghost and stale records. The rationale is that AI agents acting on inaccurate asset data compound poor decisions. — [SiliconANGLE](https://siliconangle.com/2026/04/15/axonius-targets-remediation-gap-ai-cyber-physical-assets-data-trust-layer/)
- CoreStack acquired BetterCloud (Mar 31, 2026), billing the combination as a "Unified Agentic Governance OS Across Cloud, SaaS and AI". — [AccessNewswire](https://www.accessnewswire.com/newsroom/en/computers-technology-and-internet/corestack-acquires-bettercloud-establishing-a-unified-agentic-gov-1150558); HFS commentary titled "CoreStack's BetterCloud deal: siloed..." — [HFS Research](https://www.hfsresearch.com/research/corestacks-bettercloud-deal-siloed/) (not fetched)
- Torii is being acquired by Freshworks (see the incumbents section). — [Futurum](https://futurumgroup.com/insights/freshworks-to-acquire-torii-extending-freshservice-to-ai-spend-governance/)

### Inferences
- Visibility alone is being commoditized and absorbed into ITSM suites. The remaining independents (Zylo, Productiv, Lansweeper, Oomnitza, Josys) face pressure to add action and agent layers or to sell.
- Axonius's "data trust layer" framing suggests the accuracy of the unified asset graph is the real moat, and that agents are only as good as the inventory underneath them.

### Gaps
- Not verified within the budget: Lansweeper, Oomnitza, Zylo, Productiv, Josys, Rippling IT, Kandji (rebranded Iru?), JumpCloud and Vanta (current pricing, AI agent launches and funding). These need a follow-up pass.
- Device42 is now part of Freshworks (2024). Its current standalone status was not checked.

## Ops / observability / AIOps and AI SRE

### Takeaway
The "AI SRE" niche is crowded and well funded: Resolve AI is valued at $1B+ (later reported at $1.5B) and Traversal at $1B. The vendors focus on production incidents for engineering teams, not IT asset or spend control.

### Cited Findings
- Resolve AI (founded by ex-Splunk executives) confirmed a $125M raise at a $1B valuation (Feb 2026). — [TechCrunch](https://techcrunch.com/2026/02/04/ai-sre-resolve-ai-confirms-125m-raise-unicorn-valuation/). SiliconANGLE reported a further $40M at a $1.5B valuation (Apr 16, 2026). — [SiliconANGLE](https://siliconangle.com/2026/04/16/resolve-ai-raises-40m-1-5b-valuation-optimize-production-environments/) (headline only; not fetched)
- Traversal raised $120M at a $1B valuation (Nov 2026), led by Kleiner Perkins, Redpoint and Khosla. Customers are PepsiCo, DigitalOcean, Nubank and Harvey. Revenue grew more than 9x year over year. Its ORCA-bench shows frontier models at about 25% accuracy on medium SRE tasks, with hallucination rates often above 40%. — [SiliconANGLE](https://siliconangle.com/2026/11/03/autonomous-site-reliability-engineering-startup-traversal-bags-120m-in-funding-at-a-1b-valuation/)

### Inferences
- The low benchmark accuracy suggests fully autonomous remediation is still immature. Products with human approval and recommend-then-act flows are the norm (Traversal, Axonius, Serval's Catalyst all have admins review).

### Gaps
- Datadog Bits AI, Dynatrace, PagerDuty agents, BigPanda, New Relic, Splunk/Cisco and Cleric were not researched within the budget.

## Developer portals / internal platforms

### Takeaway
Port is repositioning from internal developer portal to "agentic engineering platform", which shows the software catalog becoming a context layer for agents. It serves engineering orgs, not IT asset or spend owners.

### Cited Findings
- Port raised a $100M Series C at an $800M valuation (Dec 11, 2025) to take on Spotify's Backstage and become an "agentic AI hub" for engineering. — [TechCrunch](https://techcrunch.com/2025/12/11/port-raises-100m-at-800m-valuation-to-take-on-spotifys-backstage); [SiliconANGLE](https://siliconangle.com/2025/12/11/port-nets-100m-turn-developer-portal-agentic-ai-hub/)

### Gaps
- Cortex, OpsLevel and Backstage commercial status (Roadie, Spotify Portal) were not verified.

## AI-native agent startups for IT

### Takeaway
Serval is the breakout: $277M raised in about 13 months, valued at $3B, and explicitly displacing ServiceNow. Below it sits a long tail of seed and Series A Slack-first help desks (Ravenna, Console, Siit) and AI-native ITSM (Atomicwork). Moveworks, the earlier leader, is now part of ServiceNow.

### Cited Findings
- Serval raised a $150M Series C at a $3B valuation (Oct 29, 2026), led by Sequoia, bringing total funding to $277M. Earlier rounds: $75M Series B at $1B (Dec 2025) and $47M Series A led by Redpoint (Oct 2025). Customers include two Fortune 20 companies, Fox, WPP and Live Nation; most go live within 30 days. ARR has "doubled every quarter since December" (no figures given). Serval names ServiceNow as the main rival and cites an automaker that switched in 45 days. It is expanding into HR, finance and legal, and launching ProServal with 100+ forward-deployed automation engineers. — [SiliconANGLE](https://siliconangle.com/2026/10/29/serval-raises-150m-at-3b-valuation-to-bring-its-automation-agents-beyond-it/); [TechCrunch Series A](https://techcrunch.com/2025/10/21/serval-raises-47-million-to-bring-ai-agent-to-it-service-management/)
- Atomicwork raised a $25M Series A led by Khosla Ventures and Z47 (Jan 28, 2025) for agentic ITSM. — [SiliconANGLE](https://siliconangle.com/2025/01/28/atomicwork-raises-25m-bring-agentic-ai-management)
- Ravenna, a Slack-native help desk, raised $15M (Khosla, Madrona). Madrona positions it as "AI-native service management for mid-market and growth companies". — [Ravenna blog](https://www.ravenna.ai/blog/ravenna-raises-15m-to-build-the-future-of-internal-support); [GeekWire](https://www.geekwire.com/2025/khosla-and-madrona-back-a-seattle-startup-reimagining-internal-help-desk-support/); [Madrona](https://www.madrona.com/ravenna-ai-native-service-management/)
- Console raised $6.2M from Thrive (Jun 2025) to "free IT teams from mundane tasks with AI". — [TechCrunch](https://techcrunch.com/2025/06/02/console-raises-6-2m-from-thrive-to-free-it-teams-from-mundane-tasks-with-ai)
- Siit launched with a $5M seed round to reinvent the IT service desk. — [PR Newswire](https://prnewswire.com/news-releases/siit-launches-with-5m-seed-round-to-reinvent-it-service-desk-302298664.html)

### Inferences
- Serval's success shows buyers will rip out ServiceNow for faster time to value, but Serval's wedge is the request and workflow layer. It does not (per its coverage) own the device, license, cloud and spend inventory. A command center that fuses an asset and spend graph with acting agents is adjacent to Serval and on its likely roadmap.
- Expanding beyond IT (Serval into HR and finance, CoreStack's "governance OS") indicates the "company operating system" framing is where the well-funded players are heading.

### Gaps
- Aisera's current status, Resolve.io (the older automation vendor, distinct from Resolve AI) and Cleric's funding were not verified.
- Funding beyond the cited rounds for Ravenna, Console and Siit was not checked.

## "Single pane of glass" / "command center" pitches and past track record

### Takeaway
"Single pane of glass" is widely viewed as failed or overpromised. Dashboards aggregate data but don't reason or act, and specialist tools keep winning. The 2026 reframing is agents that reason across domains (via MCP and A2A) plus "governance OS" positioning (CoreStack/BetterCloud, ServiceNow AI Control Tower).

### Cited Findings
- Kentik (vendor blog, May 21, 2026) argues: "Dashboards aggregate data. They don't reason about it." Consolidation targeted the wrong bottleneck, specialization beat consolidation, data lakes become "data swamps", and the alternative is domain-expert AI agents chained via MCP and A2A. Cited stats: 85% of IT leaders say unified observability remains elusive, and the average enterprise runs 75+ security and monitoring tools (third-party stats, unverified). — [Kentik](https://www.kentik.com/blog/the-single-pane-of-glass-is-dead-what-network-teams-actually-need-is-intelligence)
- Network World reports that tool sprawl and AI are complicating enterprise network operations. — [Network World](https://www.networkworld.com/article/4231352/tool-sprawl-ai-complicate-enterprise-network-operations.html) (not fetched)
- Virima: "What Is a Single Pane of Glass for IT? And Why Most Tools Fall Short". — [Virima](https://virima.com/blog/single-pane-of-glass-it) (vendor; not fetched)
- CoreStack explicitly markets a "Unified Agentic Governance OS Across Cloud, SaaS and AI". — [AccessNewswire](https://www.accessnewswire.com/newsroom/en/computers-technology-and-internet/corestack-acquires-bettercloud-establishing-a-unified-agentic-gov-1150558)

### Inferences
- Past failures share three causes: no trustworthy unified data (stale or duplicate CMDBs; compare Axonius's "Verified Assets" rationale), read-only views with no action, and each domain tool owning its own workflows. An AI command center has to show it can act safely across domains, not just display them.

### Gaps
- No Reddit r/sysadmin or r/ITManagers sentiment was gathered within the budget, and no G2 data or Gartner Magic Quadrant summaries.

## Where the white space is

### Takeaway
Enterprise "command center" territory is being claimed by ServiceNow and, in the mid-market, by Freshworks through acquisition. The most underserved segment looks like small and mid-size IT teams (roughly 100–2,000 employees, often Google Workspace or M365 plus a long SaaS tail). They lack a unified, agent-driven layer that both inventories and acts across devices, SaaS licenses, AI and token spend, cloud and access at transparent prices. This is an inference from the evidence below, not a sourced finding.

### Cited Findings
- Madrona explicitly identifies mid-market and growth companies as underserved by AI-native service management. — [Madrona](https://www.madrona.com/ravenna-ai-native-service-management/)
- The AI spend governance and token-level cost attribution category is new enough that Freshworks paid to enter it in Oct 2026. — [Futurum](https://futurumgroup.com/insights/freshworks-to-acquire-torii-extending-freshservice-to-ai-spend-governance/)
- Incumbent AI pricing has become consumption-based and hard to forecast (ServiceNow assists; CIO.com's "hazy view of spend"; Microsoft SCU overage; Freshservice session overages not published). — [Constellation](https://www.constellationr.com/insights/news/servicenow-ends-ai-add-adds-context-engine-aims-scale-now-platform-usage); [CIO.com](https://www.cio.com/article/4169954/servicenows-ai-control-tower-offers-hazy-view-of-spend.html); [Microsoft](https://www.microsoft.com/security/blog/2025/11/18/agents-built-into-your-workflow-get-security-copilot-with-microsoft-365-e5/); [eesel](https://www.eesel.ai/en/blog/freshservice-freddy-ai-pricing)
- Agent accuracy remains a constraint: frontier models reach about 25% on medium SRE tasks. — [SiliconANGLE/Traversal](https://siliconangle.com/2026/11/03/autonomous-site-reliability-engineering-startup-traversal-bags-120m-in-funding-at-a-1b-valuation/)

### Inferences
- Candidate wedges:
  1. Mid-market "IT + spend + access" fusion. Combine device inventory (via MDM APIs), SaaS and AI licenses, and identity with agents that execute joiner/mover/leaver changes, license reclamation and AI-token chargeback.
  2. Governance of AI agents and AI tools themselves (shadow AI, token spend, agent permissions), which ServiceNow (AI Control Tower), CoreStack and Torii/Freshworks are all chasing.
  3. A verified data layer plus human-approved actions as the trust model, reflecting low agent accuracy and the failure of past single-pane efforts.
  4. MSPs and IT services firms managing many tenants. This segment is not covered in this research and needs validation.
- Main risks: Serval (cash-rich, expanding horizontally), Freshworks (mid-market price point plus Device42 and Torii), and Microsoft (bundles agents into E5 for M365-standardized shops).

### Gaps
- No primary buyer surveys or Reddit/G2 sentiment were gathered to validate segment pain.
- MSP-focused tooling (NinjaOne, Kaseya, ConnectWise AI agents) was not researched and may be a major competitor for an "IT company" buyer.
