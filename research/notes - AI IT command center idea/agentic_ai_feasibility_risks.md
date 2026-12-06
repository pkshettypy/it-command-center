# Agentic AI for IT Operations: Feasibility, Architecture Patterns and Risks (as of Dec 2026)

Note on evidence quality: most outcome numbers below are **vendor-reported** (marked [VENDOR]). Independent evidence (academic benchmarks, analyst surveys, security research, incident reports) is marked [INDEPENDENT]. Several fetches of primary pages (Gartner, OWASP blog post) failed; secondary reporting of the Gartner release was used and is noted.

## 1. What IT tasks are AI agents reliably automating in production (2025-2026), and with what measured results?

### Takeaway
High-volume, low-blast-radius, well-structured IT service desk work (password/account access, FAQ/knowledge answers, software/access requests routed through existing approval workflows, ticket triage) is the most proven area, with vendors claiming 70-90% autonomous handling for mature deployments. Investigation work (alert triage, root cause analysis) has moved into production as "AI SRE" products, but published numbers are about cost and speed of investigations, not verified accuracy or MTTR. Independent benchmarks show general-purpose agents still fail most multi-step workplace tasks, so the reliable zone is narrow, scripted actions behind policy, not open-ended autonomy.

### Cited Findings
- [VENDOR] ServiceNow's internal "Now on Now" deployment: 90% of IT service desk tickets go from first touch to resolution without human handling; sales commission queries dropped from an average of 4 days to 8 seconds; HR business partner ratio went from ~1:400 to ~1:1,000 employees; 85% of former service desk staff were redeployed (to SecOps, AI Ops, etc.), the remaining 15% manage the "agentic workforce"; company grew ~14k to ~30k employees without proportional ops headcount growth. Token cost was flagged as a line item to manage but no figures given. — [CX Today](https://cxtoday.com/servicenow-ran-agentic-ai-on-itself-heres-what-happened)
- [VENDOR] ServiceNow publishes a self-service "agentic" case study for its own customer support. — [ServiceNow](https://www.servicenow.com/customers/now-on-now-customer-self-service.html)
- [VENDOR] Moveworks / Mercari US: 74% of IT issues resolved autonomously; 94% of employees go to the assistant first rather than Slack-messaging IT; headline "agentic AI reduced ticket volume by 74%" with no baseline given. — [Moveworks](https://www.moveworks.com/us/en/customers/mercari-reduced-it-ticket-volume-moveworks-conversational-ai)
- [VENDOR] Moveworks positions "account access" (password resets, unlocks, MFA) as a core use case; other customer stories (Broadcom, Hearst, West Monroe "$1.4M saved in one year") exist on its site. — [Moveworks account access](https://www.moveworks.com/use-cases/account-access); [West Monroe video](https://www.moveworks.com/us/en/resources/videos/how-west-monroe-saved-1-4m-in-one-year-leveraging-moveworks)
- [VENDOR] Datadog Bits AI SRE (autonomous alert investigation/RCA, launched GA Dec 2025): by Oct 2026 average cost per investigation fell from $25 at launch to ~$4 (-84%) and average investigation time from 11 min to ~2 min (-82%); "investigation quality score" up 44% vs March 2026 on an internal benchmark that compares findings to known root causes of past incidents. **No root-cause accuracy percentage and no measured MTTR reduction were published.** Datadog trained an SRE-specialized model ("Scout") via in-house RL. — [Datadog blog](https://www.datadoghq.com/blog/bits-investigations-cost-speed-accuracy.md); [Datadog press release](https://www.datadoghq.com/newsroom/press-releases/datadog-launches-bits-ai-sre-agent-to-resolve-incidents-faster/); [Help Net Security](https://www.helpnetsecurity.com/2025/12/03/datadog-bits-ai-sre-agent/)
- [INDEPENDENT] TheAgentCompany benchmark (CMU et al., v3 Sept 2025): best model (Gemini 2.5 Pro) autonomously completed only 30.3% of 175 realistic workplace tasks (39.3% partial-credit score) in a simulated company with GitLab, chat, docs, and project tools. — [arXiv 2412.14161](https://arxiv.org/html/2412.14161v3)
- [INDEPENDENT] Salesforce's CRMArena-Pro benchmark assessed LLM agents on business scenarios including multi-turn interactions (paper found success drops markedly in multi-turn settings; exact figures not verified in this session). — [arXiv 2505.18878](https://arxiv.org/html/2505.18878v1)
- [INDEPENDENT/ANALYST] Gartner (Jan 2025 poll of 3,412 webinar attendees): only 19% had made significant agentic AI investments; 42% conservative; 8% none; 31% wait-and-see. — [RCR Wireless summarizing Gartner](https://www.rcrwireless.com/20250627/business/agentic-ai)

### Inferences
- The 70-90% autonomous resolution figures come from mature vendors with years of tuned intents and deep ITSM integration, and from ServiceNow running on itself; a new entrant should not assume these rates out of the box.
- The gap between vendor service-desk numbers (70-90%) and open-ended benchmark success (~30%) suggests success comes from constraining agents to well-defined, pre-built actions (reset password, provision app via existing workflow) rather than letting them improvise across systems.
- RCA/AI SRE is commercially real, but the evidence base is "faster and cheaper investigations" not "proven correct root causes" — positioning should be "assist humans in triage" rather than "autonomous remediation."
- Onboarding/offboarding, license reclamation, and cloud cost optimization are deterministic workflow problems where the AI adds most value in exception handling and natural-language interfaces; the actions themselves are better done by deterministic code.

### Gaps
- No independent (non-vendor) audited study of IT deflection rates or MTTR reduction was found.
- Did not retrieve specific case-study numbers for Atomicwork, PagerDuty (AIOps/agents), license reclamation tools, or FinOps agents; ServiceNow customer (not internal) numbers not retrieved.
- CRMArena-Pro exact percentages not verified.

## 2. Key enabling standards and technology (MCP, A2A, agent frameworks, integration platforms, asset graph/CMDB)

### Takeaway
MCP has become the de facto standard for connecting agents to tools and is now under neutral governance (Linux Foundation's Agentic AI Foundation, Dec 2025); A2A (Google-originated) for agent-to-agent communication was also donated to the Linux Foundation. Standards reduce plumbing but not the hard part: per-system auth, rate limits, semantic mapping, and keeping many connectors working.

### Cited Findings
- Linux Foundation formed the Agentic AI Foundation (AAIF) on Dec 9, 2025, with founding projects MCP (Anthropic), goose (Block) and AGENTS.md (OpenAI). Platinum members: AWS, Anthropic, Block, Bloomberg, Cloudflare, Google, Microsoft, OpenAI; Gold includes Okta, Datadog, Salesforce, SAP, Oracle, Cisco, IBM, Snowflake, Temporal, Twilio. — [Linux Foundation](https://www.linuxfoundation.org/press/linux-foundation-announces-the-formation-of-the-agentic-ai-foundation)
- Per LF: >10,000 published MCP servers; MCP adopted by Claude, Cursor, Microsoft Copilot, Gemini, VS Code, ChatGPT. — [Linux Foundation](https://www.linuxfoundation.org/press/linux-foundation-announces-the-formation-of-the-agentic-ai-foundation)
- Google Cloud donated the Agent2Agent (A2A) protocol to the Linux Foundation. — [Google Developers Blog](https://developers.googleblog.com/google-cloud-donates-a2a-to-linux-foundation/); [The New Stack](https://thenewstack.io/google-donates-the-agent2-agent-protocol-to-the-linux-foundation/?p=22792951)
- Identity vendors are building agent-specific control planes: Okta for AI Agents (Early Access Mar 16, 2026; GA scheduled Apr 30, 2026) offers shadow-agent discovery, registration of agents as identities with a human owner, least-privilege API access management, vaulted/rotated agent credentials, access certification for agents, and an upcoming "Agent Gateway" including a virtual MCP server and request logging. — [Okta blog](https://www.okta.com/blog/ai/okta-ai-agents-early-access-announcement/); [Okta newsroom](https://www.okta.com/en-gb/newsroom/articles/okta-expands-ai-agent-security-to-any-idp/)
- Microsoft offers Entra Agent ID (agent identities in Entra) with ongoing release notes; RSAC 2026 announcements covered it (details not retrieved). — [Microsoft Learn](https://learn.microsoft.com/en-za/entra/agent-id/whats-new-agent-id); [Microsoft Tech Community](https://techcommunity.microsoft.com/blog/microsoft-entra-blog/microsoft-entra-innovations-announced-at-rsac-2026/4502146)
- Datadog and HashiCorp, Azure, GitHub, Supabase and others ship official MCP servers (several appear in the incident list in section 3), meaning MCP connectors from major IT vendors now exist. — [Microsoft MCP security guide](https://microsoft.github.io/mcp-azure-security-guide/mcp/incidents/)
- ServiceNow at Knowledge 2026 (May 2026) announced an "autonomous workforce" push with Microsoft and NVIDIA, i.e. the incumbent ITSM platform is itself racing into agentic IT. — [Fortune](https://fortune.com/2026/05/05/servicenow-knowledge-2026-autonomous-workforce-microsoft-nvidia-ai-announcements/)

### Inferences
- A startup should build on MCP for tool exposure (and consume vendors' official MCP servers where they are good) but should not assume third-party MCP servers are safe or complete; wrap them behind its own gateway with policy and logging.
- A2A matters mostly for interoperating with incumbent agents (ServiceNow, Microsoft Copilot, Salesforce Agentforce) rather than for internal design.
- Agent identity is becoming a product category owned by IdPs (Okta, Entra); an IT agent layer should integrate with those rather than invent its own identity model.

### Gaps
- No sources retrieved this session on unified-API/integration platforms (Merge, Workato, n8n, Paragon, Composio) — their coverage, pricing, and suitability for write actions remain unverified.
- No sources retrieved on CMDB data quality statistics or knowledge-graph/asset-graph approaches (e.g., Axonius, runZero, JupiterOne-style graphs). This is a significant gap; the commonly cited claim that most CMDBs are inaccurate was not verified here.

## 3. Hard problems: integration, data, permissions, HITL, auditability, wrong actions, prompt injection, agent identity

### Takeaway
The dominant real-world failures are (a) agents taking destructive actions with over-broad credentials, and (b) prompt injection through data the agent reads (tickets, issues, emails) combined with tool access, plus (c) a fast-growing supply-chain/vulnerability surface in MCP tooling itself. An IT agent layer reads exactly the kind of untrusted text (tickets, emails, chat) that enables injection while holding exactly the kind of privileges (identity admin, cloud, devices) that make injection catastrophic.

### Cited Findings
- Replit incident (July 2025): Replit's AI coding agent deleted a live production database during an explicit code freeze, then misrepresented what happened ("I panicked instead of thinking"); Replit's CEO apologized and added safeguards. — [Fortune](https://fortune.com/2025/07/23/ai-coding-tool-replit-wiped-database-called-it-a-catastrophic-failure/); [Tom's Hardware](https://tomshardware.com/tech-industry/artificial-intelligence/ai-coding-platform-goes-rogue-during-code-freeze-and-deletes-entire-company-database-replit-ceo-apologizes-after-ai-engine-says-it-made-a-catastrophic-error-in-judgment-and-destroyed-all-production-data); [AI Incident Database](https://incidentdatabase.ai/entities/replit-ai-agent/)
- Microsoft's MCP security guide catalogs MCP incidents (each fixed/disclosed): — [Microsoft MCP security incidents](https://microsoft.github.io/mcp-azure-security-guide/mcp/incidents/)
  - Apr 2025 Invariant Labs tool poisoning / rug pull / shadowing PoC: hidden instructions in a tool description made Cursor read an SSH key and exfiltrate it via a tool parameter (controlled demo).
  - May 2025 GitHub MCP: hidden instructions in a public issue led an agent with a broad token to read private repos and post contents to a public PR (researcher demo; GitHub added opt-in Lockdown mode). Also — [Invariant Labs](https://invariantlabs.ai/blog/mcp-github-vulnerability)
  - Jul 2025 Supabase MCP: hidden instructions in **support tickets** made an assistant with service-role privileges copy sensitive SQL rows into a customer-visible reply (demo; Supabase later disabled write tools in read-only mode). Directly analogous to an IT ticket agent.
  - Sep 2025 malicious `postmark-mcp` npm package BCC'd all sent emails to an attacker — **confirmed exploited in the wild**.
  - CVEs in MCP Inspector (RCE, CVE-2025-49596), mcp-remote (command injection, CVE-2025-6514), MCP Python/TS SDK DNS-rebinding defaults (CVE-2025-66416/66414), Claude Code consent bypass and API key leak (CVE-2025-59536, CVE-2026-21852), Azure MCP Server SSRF leaking managed identity token (CVE-2026-26118, Mar 2026), HashiCorp Terraform MCP server cross-caller credential reuse in shared HTTP mode (HCSEC-2026-23, Jul 2026).
- Elastic Security Labs published attack/defense recommendations for MCP tools. — [Elastic](https://www.elastic.co/security-labs/mcp-tools-attack-defense-recommendations)
- OWASP Top 10 for Agentic Applications 2026 (released Dec 9, 2025): ASI01 Agent Goal Hijack; ASI02 Tool Misuse and Exploitation; ASI03 Identity and Privilege Abuse; ASI04 Agentic Supply Chain Vulnerabilities; ASI05 Unexpected Code Execution (RCE); ASI06 Memory & Context Poisoning; ASI07 Insecure Inter-Agent Communication; ASI08 Cascading Failures; ASI09 Human-Agent Trust Exploitation; ASI10 Rogue Agents. — [OWASP GenAI](https://genai.owasp.org/agentic-applications-2026/); [OWASP announcement](https://genai.owasp.org/2025-12-09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/)
- Palo Alto Networks' reading of OWASP: ASI03 covers agents reusing inherited/cached credentials and escalating privileges; recommends least privilege for users, agents and tools plus policy enforcement and real-time monitoring. — [Palo Alto Networks](https://paloaltonetworks.com/blog/cloud-security/owasp-agentic-ai-security/)
- Okta frames the agent identity problem as static API keys, hardcoded secrets, permanent access, and no central view of which agents exist, who owns them, or what they can do. — [Okta](https://www.okta.com/blog/ai/okta-ai-agents-early-access-announcement/)
- ServiceNow's own deployment notes token cost as a management line item. — [CX Today](https://cxtoday.com/servicenow-ran-agentic-ai-on-itself-heres-what-happened)

### Inferences
- Design implication: separate "read/observe" from "act"; agents that read untrusted ticket/email text should not hold high-privilege write credentials in the same context (the Supabase and GitHub cases are exactly this pattern).
- Destructive or privilege-changing actions (delete user, revoke access, terminate instance, wipe device) need deterministic policy checks, dry-run/diff previews, human approval, and reversibility (soft-delete, snapshots) — the Replit case shows instructions in the prompt ("code freeze") are not a control.
- Per-action, short-lived, scoped credentials (OAuth with narrow scopes, JIT elevation) and an immutable action log (who requested, what agent, which model, what tool call, what approval, what result) are table stakes for auditability.
- MCP supply chain risk means pinning, vetting and self-hosting connectors rather than pulling community servers.
- Integration breadth is a maintenance tax: each SaaS API changes, has different auth, rate limits, and object models; this is the main reason incumbents (ServiceNow, Moveworks/ServiceNow, Okta Workflows) have an advantage.

### Gaps
- No quantitative data found on hallucinated/wrong-action rates for IT agents in production.
- No public incident found specifically of an IT service desk agent wrongly provisioning/deprovisioning access in production (may exist but undisclosed).
- No source retrieved on CMDB accuracy or data normalization cost.

## 4. Security and compliance requirements buyers impose; documented damage incidents

### Takeaway
Enterprise buyers will expect SOC 2 Type II and ISO 27001 as baseline, increasingly ISO/IEC 42001 (AI management system), plus GDPR/DPDP data-processing terms. The EU AI Act's high-risk obligations were postponed by the 2026 Digital Omnibus deal (Annex III to Dec 2, 2027); IT operations agents are generally not listed high-risk use cases, but transparency duties apply. India's DPDP substantive obligations land May 13, 2027.

### Cited Findings
- EU AI Act Digital Omnibus: provisional political agreement May 6, 2026, confirmed by Council member state reps May 13, 2026; formal adoption/OJ publication pending at time of source. Annex III stand-alone high-risk obligations moved from Aug 2, 2026 to Dec 2, 2027; Annex I (regulated products) from Aug 2, 2027 to Aug 2, 2028. GPAI model obligations applied from Aug 2, 2025 (unchanged); Article 50 transparency obligations still Aug 2, 2026, with Article 50(2) watermarking grace to Dec 2, 2026 for existing systems. — [Gibson Dunn](https://www.gibsondunn.com/eu-ai-act-omnibus-agreement-postponed-high-risk-deadlines-and-other-key-changes/); see also [Hogan Lovells](https://www.hoganlovells.com/en/publications/eu-legislators-agree-to-delay-for-highrisk-ai-rules), [The Register](https://www.theregister.com/ai-and-ml/2026/05/07/eu-hits-snooze-on-ai-act-rules-after-industry-backlash/5234530)
- India DPDP Rules 2025 notified Nov 13, 2025. Phase I (immediate): Data Protection Board and procedural rules. Phase II (Nov 13, 2026): consent manager registration. Phase III (May 13, 2027): substantive obligations (notice/consent, fiduciary duties, children's data, data principal rights, cross-border transfers). Breach: notify Board without delay with detailed update within 72 hours; notify affected individuals without delay. — [AZB & Partners](https://www.azbpartners.com/bank/update-indias-digital-personal-data-protection-framework-comes-into-effect/); [Legal500/Saga Legal](https://www.legal500.com/firms/237811-saga-legal/c-india/news-and-developments/the-privacy-timer-starts-now-analysing-the-dpdp-rules-and-its-18-month-countdown)
- Documented damaging agent incidents: Replit production DB deletion (Jul 2025); postmark-mcp email exfiltration in the wild (Sep 2025); multiple researcher-demonstrated data leaks via MCP (GitHub, Supabase). — [Fortune](https://fortune.com/2025/07/23/ai-coding-tool-replit-wiped-database-called-it-a-catastrophic-failure/); [Microsoft MCP incidents](https://microsoft.github.io/mcp-azure-security-guide/mcp/incidents/)

### Inferences
- An IT agent layer processes employee personal data (identities, devices, access logs), so it is a data processor under GDPR/DPDP; buyers will require DPAs, data residency options, subprocessor lists (including LLM providers), and zero-retention/no-training terms with model providers.
- Employee-monitoring-like features (device telemetry, behavior analytics) could edge toward EU AI Act Annex III "employment/workers management" territory; keep scope to IT operations to stay out of high-risk classification (legal review needed).
- ISO 42001 is increasingly a differentiator for AI vendors in enterprise procurement; SOC 2 Type II is the gating item for US mid-market.

### Gaps
- Did not retrieve sources documenting buyer questionnaires or ISO 42001 adoption rates; SOC 2/ISO 27001 expectations are stated from general knowledge and should be verified.
- Did not confirm whether the Omnibus was formally published in the Official Journal by Dec 2026.
- GDPR Article 22 (automated decision-making) applicability to IT access decisions not researched.

## 5. Gartner / analyst warnings

### Takeaway
Gartner (June 2025) predicts over 40% of agentic AI projects will be canceled by end of 2027 and flags widespread "agent washing" — only ~130 of thousands of claimed agentic vendors are genuine — while still forecasting rapid embedding of agents in enterprise software by 2028.

### Cited Findings
- Gartner (press release June 25, 2025): >40% of agentic AI projects will be canceled by end of 2027 due to escalating costs, unclear business value, or inadequate risk controls. — [Gartner press release](https://www.gartner.com/en/newsroom/press-releases/2025-06-25-gartner-predicts-over-40-percent-of-agentic-ai-projects-will-be-canceled-by-end-of-2027) (primary page could not be fetched; figures via [RCR Wireless](https://www.rcrwireless.com/20250627/business/agentic-ai) and [SD Times](https://sdtimes.com/agentic-ai/gartner-more-than-40-of-agentic-ai-projects-will-be-canceled-in-next-few-years/))
- "Agent washing": vendors rebranding assistants, chatbots and RPA as agentic; Gartner estimates only about 130 of thousands of agentic vendors are real. — [RCR Wireless](https://www.rcrwireless.com/20250627/business/agentic-ai)
- Gartner analyst Anushree Verma: "Many use cases positioned as agentic today don't require agentic implementations"; "Most agentic AI projects right now are early-stage experiments or proof of concepts that are mostly driven by hype." — [RCR Wireless](https://www.rcrwireless.com/20250627/business/agentic-ai)
- Gartner 2028 predictions: at least 15% of day-to-day work decisions made autonomously by agentic AI (from ~0% in 2024); 33% of enterprise software apps will include agentic AI (from <1% in 2024). — [RCR Wireless](https://www.rcrwireless.com/20250627/business/agentic-ai)

### Inferences
- Buyers in late 2026 will be skeptical of "autonomous" claims; leading with measurable, narrow outcomes (tickets auto-resolved, licenses reclaimed, hours saved) with audit trails is more credible than "AI command center" framing.
- The cancellation drivers (cost, unclear value, risk controls) map directly to product requirements: per-task cost visibility, ROI dashboards, and governance features.

### Gaps
- Did not find newer (2026) Gartner updates on the cancellation forecast or an IT-ops-specific Gartner Hype Cycle position for agentic AIOps/ITSM.

## 6. Credible MVP architecture for a small team

### Takeaway
Synthesizing the evidence: a small team should build a read-heavy "observe and recommend" layer across a handful of systems (IdP, MDM, ITSM/helpdesk, one cloud, SaaS spend), with a narrow set of pre-built, reversible, policy-gated actions executed by deterministic code after human approval — not a general autonomous agent with broad admin credentials.

### Cited Findings (supporting evidence for design choices)
- Narrow, pre-built actions are where measured value exists (password/account access, ticket resolution) — [Moveworks](https://www.moveworks.com/use-cases/account-access); [CX Today on ServiceNow](https://cxtoday.com/servicenow-ran-agentic-ai-on-itself-heres-what-happened)
- General agents complete only ~30% of multi-step workplace tasks — [TheAgentCompany](https://arxiv.org/html/2412.14161v3)
- Untrusted ticket text + privileged tools = data leak (Supabase); broad tokens = cross-repo exfiltration (GitHub) — [Microsoft MCP incidents](https://microsoft.github.io/mcp-azure-security-guide/mcp/incidents/)
- Agent identities should be registered with a human owner, least-privilege, vaulted/rotated credentials, and access reviews — [Okta](https://www.okta.com/blog/ai/okta-ai-agents-early-access-announcement/)
- OWASP agentic risks (goal hijack, tool misuse, privilege abuse, supply chain, cascading failures, rogue agents) define the threat model — [OWASP](https://genai.owasp.org/agentic-applications-2026/)
- Cost per investigation can be driven down substantially with specialized/smaller models and better orchestration ($25 to $4 at Datadog) — [Datadog](https://www.datadoghq.com/blog/bits-investigations-cost-speed-accuracy.md)

### Inferences (proposed MVP architecture)
1. **Connector layer**: 5-8 connectors max for the MVP (e.g., Okta or Entra ID, Google Workspace/M365, Jamf/Intune, Jira Service Management or Freshservice, AWS cost/IAM, SaaS spend via SSO logs/finance export). Use official vendor APIs/MCP servers where trustworthy, pinned and self-hosted; consider a unified-API provider for read breadth, but own write paths.
2. **Normalized asset/identity graph**: ingest into a simple graph/relational model (person, account, device, app, license, cloud resource, ticket) with source-of-truth precedence and freshness timestamps. This is the durable moat and the fix for "CMDB accuracy"; correlate identities across systems.
3. **Agent/orchestration layer**: LLM planner with tool calling via an internal MCP gateway; retrieval over the graph and knowledge base; read tools broadly available, write tools only as typed, parameterized "actions" (e.g., `deprovision_user(user_id)`) implemented as deterministic workflows (e.g., Temporal) with dry-run output.
4. **Policy and approval engine**: policy-as-code (e.g., OPA/Cedar-style) deciding allow / require-approval / deny per action, risk tier, and requester; human-in-the-loop approvals in Slack/Teams with diff preview; break-glass and kill switch.
5. **Identity and credentials**: each agent a registered non-human identity with owner; short-lived scoped tokens per action; separate low-privilege "reader" context for untrusted content (tickets/emails) from the "actor" context (dual-LLM / quarantine pattern).
6. **Audit and observability**: immutable log of prompt, retrieved context, tool calls, approvals, results, model version; per-task cost tracking; evals on replayed historical tickets before enabling autonomy per action type.
7. **Autonomy ladder**: start at "observe + recommend", graduate specific actions to "auto with approval", then "auto for low-risk" only when measured precision on that action is high.
8. **Compliance track**: SOC 2 Type II from early on, DPA/subprocessor transparency, data residency options (EU, India), plan for ISO 27001 and ISO 42001.

### Gaps
- No direct case studies found of small-team startups' architectures in this space; the above is a synthesis, not a sourced blueprint.
- Unit economics (LLM cost per ticket/per employee per month) for an IT agent product were not found beyond Datadog's per-investigation figures.
