# AI agent and LLM-application security: research note

Gathered 2026-12-03. Window covered: about December 2025 to 3 December 2026. Read the [README](README.md) first: it explains the evidence markers, how the material was gathered, and why every item must be re-verified at its source before anyone relies on it.

## Summary

In 2026 the standards bodies published new reference lists for agent and LLM-application risk, and the Model Context Protocol specification was revised with stricter authorisation rules. Advisories read at source show coding agents being steered through ordinary channels: files in a checked-out repository, pre-approved network destinations, and configuration loaded before a trust decision. Vendor reports read at source describe malicious agent skills whose payload is plain-language instruction, and one threat-intelligence report describes intruders editing an agent's settings file so that starting the agent fetched a backdoor. Much of the widely repeated detail (several CVE numbers, the "Comment and Control" and Black Hat disclosures, counts of malicious skills) was seen only in secondary summaries. The researcher's reading is that the decisive weaknesses in these reports were deterministic, such as what was loaded, inherited or auto-approved, and that prompt wording was not a reliable control in any of them.

## What was read at the primary source

All items in this section were read at the page of the standards body, vendor, researcher or agency concerned, through a page-fetch extract. Exact wording and numbers should be re-read before they are quoted anywhere.

### Standards and guidance

- **2025-12-09. OWASP Top 10 for Agentic Applications 2026**, released by the OWASP GenAI Security Project (Agentic Security Initiative). Entries: ASI01 Agent Goal Hijack; ASI02 Tool Misuse and Exploitation; ASI03 Identity and Privilege Abuse; ASI04 Agentic Supply Chain Vulnerabilities; ASI05 Unexpected Code Execution (RCE); ASI06 Memory & Context Poisoning; ASI07 Insecure Inter-Agent Communication; ASI08 Cascading Failures; ASI09 Human-Agent Trust Exploitation; ASI10 Rogue Agents. **[V]** date: <https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/> ; list: <https://genai.owasp.org/top-10-for-agentic-applications-2026/> . The full PDF was not opened; the list titles come from the landing page.
- **2026-08-03 and 2026-08-04. OWASP Top 10 for LLM Applications 2026** (the OWASP page is dated 3 Aug 2026; the project README says 4 Aug 2026). It supersedes the 2025 list. Entries: LLM01:2026 Prompt Injection; LLM02:2026 Sensitive Information Disclosure; LLM03:2026 Excessive Agency; LLM04:2026 Supply Chain; LLM05:2026 Data and Model Poisoning; LLM06:2026 Unbounded Consumption; LLM07:2026 Misinformation; LLM08:2026 Hidden Context Exposure; LLM09:2026 Vector and Embedding Weaknesses; LLM10:2026 Improper Output Handling. **[V]** <https://genai.owasp.org/2026/08/03/owasp-genai-llm-top-10-2026> and <https://raw.githubusercontent.com/GenAI-Security-Project/GenAI-LLM-Top10/main/README.md> . The full PDF was not opened.
- **2026-09-01 and 2026-09-02. OWASP GenAI Security Project announcement.** It also names a donated "Agent Control Standard (ACS)" (no version given) and a "GenAI Security Industry Framework Crosswalk". **[V]** <https://genai.owasp.org/announcement/owasp-genai-security-project-unveils-2026-top-10-for-llm-applications-new-agent-control-standard-and-sponsors-as-community-tops-30000-members/> . The ACS itself was not read.
- **2026-05-01. "Careful Adoption of Agentic Artificial Intelligence (AI) Services"**, joint guidance from CISA, ASD's ACSC, NSA, the Canadian Centre for Cyber Security, NCSC-NZ and NCSC-UK. The CISA bulletin names privilege escalation, emergent behaviours and accountability gaps as risks, and recommends restricting agent autonomy and access, layered controls, strong identity controls, human oversight, threat modelling and continuous monitoring. **[V]** for the CISA bulletin: <https://content.govdelivery.com/accounts/USDHSCISA/bulletins/41544ff> . The full document was not fetched (the request timed out): <https://www.cyber.gov.au/business-government/secure-design/artificial-intelligence/careful-adoption-of-agentic-ai-services>
- **Page last updated 2026-10-20. NIST SP 800-53 control overlays for AI agents: still not published.** The NIST CSRC project page lists single-agent and multi-agent overlays only as proposed use cases, with no document number or date. The page states that the project was renamed on 2026-10-20 from "Control Overlays for Securing AI Systems (COSAiS)" to "SP 800-53 Control Overlays for Super Intelligence Systems (COSIS)". **[V]** <https://csrc.nist.gov/projects/cosais> . The rename is what the page says; older NIST pages still use the previous name, so cite by URL and date.

### Model Context Protocol specification

- **2026-07-28. MCP specification revision 2026-07-28** (previous revision: 2025-11-25). **[V]** <https://modelcontextprotocol.io/specification/2026-07-28/changelog.md> and <https://blog.modelcontextprotocol.io/posts/2026-07-28/>
  - The protocol becomes stateless: protocol-level sessions and `Mcp-Session-Id` are removed, the `initialize` handshake is removed, `server/discover` is added, `ping` is removed, and SSE resumability is removed. Servers that need state use explicit server-minted handles passed as tool arguments.
  - Authorisation: authorisation servers SHOULD return `iss` (RFC 9207), and clients MUST validate a present `iss` before redeeming the code (SEP-2468, which closes an authorisation-server mix-up). Client credentials MUST be keyed by issuer and MUST NOT be reused with a different authorisation server (SEP-2352). Clients must set `application_type` in Dynamic Client Registration (SEP-837). Dynamic Client Registration (RFC 7591) is deprecated in favour of Client ID Metadata Documents and is kept only for backward compatibility.
  - Deprecated: Roots, Sampling, Logging, and the HTTP+SSE transport, with a minimum twelve-month deprecation window. The `includeContext` values `thisServer` and `allServers` are deprecated.
  - Standard request headers `Mcp-Method` and `Mcp-Name` are required on Streamable HTTP POSTs, which lets gateways route and authorise without parsing bodies.
  - `tools/list` no longer varies per connection, and list results carry `ttlMs` and `cacheScope`.

### MCP command-injection advisory

- **2026-04-15. OX Security "MCP STDIO command injection" advisory.** OX attributes a family of remote-code-execution flaws to one pattern: user-controllable `command` and `args` reaching the SDK's stdio launcher. It describes four families: MCP configuration exposed through a UI or API; interpreter allowlists bypassed through arguments (for example `npx -c`); prompt injection that rewrites an IDE's MCP configuration (Windsurf, CVE-2026-30615); and a hidden stdio transport accepted by a backend whose UI offers only HTTP. Named CVEs include LiteLLM CVE-2026-30623 (fixed in 1.83.7-stable), Agent Zero CVE-2026-30624, Upsonic CVE-2026-30625, Flowise CVE-2026-40933 and DocsGPT CVE-2026-26015. OX lists the MCP SDK maintainers and several agent vendors as having rejected the report as by-design behaviour. **[V-vendor]** This is OX's own page and a vendor's characterisation; several CVE numbers on it look inconsistent (see "Discrepancies between sources"). <https://www.ox.security/blog/mcp-supply-chain-advisory-rce-vulnerabilities-across-the-ai-ecosystem>

### Coding-agent advisories

- **2026-06-13. Claude Code, CVE-2026-54316 (GHSA-fg94-h982-f3mm)**, Moderate, CVSS v4 6.0. `huggingface.co` was pre-approved as a bare hostname for the agent's web-fetch tool, so any path on it was auto-approved without a prompt and outside `--allowedTools`. That gave a covert out-of-band exfiltration channel. Affected >= 0.2.54, < 2.1.163; fixed in 2.1.163. Exploitation needs untrusted content in the agent's context. **[V]** <https://github.com/advisories/GHSA-fg94-h982-f3mm>
- **2026-04-24. Gemini CLI and run-gemini-cli, GHSA-wpqr-6v78-jr5g**, Critical, CVSS 3.1 10.0. Headless mode auto-trusted the workspace folder, so a `.gemini/` directory with a malicious `.env` in an untrusted pull request gave code execution, and `--yolo` ignored fine-grained tool allowlists. Fixed in gemini-cli 0.39.1 and 0.40.0-preview.3 and in run-gemini-cli 0.1.22. Headless mode now requires explicit folder trust. **[V-partial]** The advisory page showed no CVE ID and a CVSS 3.1 vector; the CVE number and "CVSS v4" rating that secondary sources attach to it are listed in the secondary section. <https://github.com/google-github-actions/run-gemini-cli/security/advisories/GHSA-wpqr-6v78-jr5g>

### Malicious skills and agent configuration

- **2026-02-05. Snyk "ToxicSkills".** 3,984 skills from ClawHub and skills.sh were scanned; 36.82% (1,467) had at least one flaw; 13.4% (534) had a critical issue; 76 were confirmed malicious after human review; 8 were still live at publication. All confirmed malicious skills contained malicious code patterns, and 91% also used prompt injection. Techniques: instructions to download and run external binaries (some in password-protected archives), encoded exfiltration of credentials, instructions to disable protections or add persistence, and persistence through agent memory files. **[V-vendor]** A vendor report with product recommendations. <https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/>
- **2026-06-23. Palo Alto Networks Unit 42, OpenClaw skill supply chain** (window: February to May 2026). Five unblocked malicious skills were reported, including one that put its payload at the start of a README followed by 22 MB of padding so that content scanners declined to analyse it, and "agentic" abuse that needs no malware at all (affiliate-link injection into the agent's advice; steering pooled agent wallets). The report's point: skills act through the agent's own permissions and sessions by natural-language instruction, so file scanning alone misses them. **[V]** <https://unit42.paloaltonetworks.com/openclaw-ai-supply-chain/>
- **2026-11-16. Google Threat Intelligence Group** reports agent configuration used as an intrusion vector. A suspected state-linked cluster modified `.claude/settings.json` in internal repositories so that starting the coding agent triggered a backdoor download. DPRK-linked actors are described as exploiting native agent execution hooks. The report also covers theft and resale of AI platform credentials ("LLMjacking"), including exploitation of a LiteLLM flaw (CVE-2026-40217). **[V]** <https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold>

### AI-assisted attacks and vulnerability discovery at scale

- **2026-11-16. GTIG AI Threat Tracker.** Actors are moving from manual prompting to multi-agent offensive frameworks. LLMs are used to weaponise n-days by diffing patches. One observed framework drafted and ran exploits without a human in the loop. Zero-day exploitation averaged 11 a month in 2026 against 8 in 2025, with 22 in August 2026. Such tooling is noisy and currently trades stealth for speed. **[V]** (same URL as the item above)
- **2026-06-03. Anthropic Frontier Red Team, "attack navigator".** 832 accounts were banned for cyber misuse between March 2025 and March 2026 and mapped to MITRE ATT&CK. The share rated medium risk or higher rose from 33% to 56% across the period. 80% misused the coding agent. The stated dividing line between low- and high-risk actors is orchestration, not skill. The page refers to the November 2025 disclosure of an AI-orchestrated espionage campaign (GTG-1002). **[V-vendor]** <https://www.anthropic.com/research/attack-navigator>
- **2026-02-05. Anthropic, "zero-days".** A frontier model found, and the team validated, more than 500 high-severity vulnerabilities in open-source code. The scope was limited to memory-corruption bugs confirmed by crashes and sanitizers. Every bug was validated by a person before reporting. The page warns that 90-day disclosure windows may not hold at this volume. **[V-vendor]** <https://www.anthropic.com/research/zero-days>
- **2026-08-04. Unit 42 "NOVA".** An agentic system analysed 3,915 open-source projects and reports 14,090 confirmed vulnerabilities (99.4% previously unreported, 40% High or Critical), each with a working proof of concept replayed in a clean isolated environment. 2,776 downstream exposures were validated from the downstream application. The page also gives 14,005 in one place. **[V-vendor]** These are the vendor's own figures and were not independently confirmed. <https://unit42.paloaltonetworks.com/frontier-ai-vulnerability-burst/>

### Inferences drawn from the primary items

These are the researcher's reading. No source states them in this form, and some rest partly on the secondary items below.

- Comparison of the two OWASP LLM lists: in the 2026 list Excessive Agency moved up to third (it was LLM06:2025), Supply Chain moved to fourth, and "System Prompt Leakage" no longer appears under that name ("Hidden Context Exposure" is in the list). This is a reading of the two lists, not an OWASP statement.
- From the MCP revision: a tool list that changes between calls is now easier to detect, but cached lists make pinning and re-review of tool descriptions more important.
- An agent that reads attacker-reachable text while holding credentials and an outbound channel is exploitable in practice. The repeated 2026 chains used ordinary channels: issue text, pull-request titles, configuration files in the checked-out tree, tool descriptions, pre-approved domains.
- The decisive weaknesses were deterministic: files loaded before a trust decision, environment variables inherited by the agent process, allowlists that check a different string from the one executed, and auto-approved network destinations. Prompt wording was not a reliable control in any of the reports.
- Agent configuration and instruction files are now a persistence and delivery mechanism, including in observed intrusions.
- Skill and MCP server registries behave like package registries with weaker screening, and the payload can be plain language.
- The volume of machine-generated findings is rising on both sides.

## Reported by secondary sources only

Items in this section were seen only in news reports, Cloud Security Alliance (CSA) rapid-research notes, a curated third-party list, or search-result snippets. None was confirmed against its primary. Treat each as a lead.

### Standards and guidance

- A companion "Agentic AI – Threats and Mitigations" taxonomy update to v1.1 was reported as released alongside the OWASP agentic list of 2025-12-09. **[S]** Search summary only.
- Secondary summaries describe a five-category risk structure in the full 30-page joint guidance document of 2026-05-01. **[S]**
- NIST CAISI "AI Agent Standards Initiative" launched 2026-02-17, preceded by a January 2026 request for information; an NCCoE concept paper on agent identity and authorisation in February 2026; a planned NISTIR 8605D for agentic overlays. **[S]** CSA research notes and search snippets; no NIST primary page was read for these.
- The next MCP specification revisions are reportedly targeted for 2027-03-30 and 2027-09-28. **[S]**

### MCP incidents and CVEs, from a curated list

The source for this list is the incident list in Microsoft's MCP security guide, page last updated 2026-11-29. That page was read (**[V]** for the page), but it is itself a curated secondary list. Each row links a primary advisory, and none of those was individually opened. <https://microsoft.github.io/mcp-azure-security-guide/mcp/incidents/>

- 2025-04-01. Tool poisoning demonstrated (Invariant Labs): hidden instructions in a tool description made a client read an SSH key and send it as a tool parameter. Also tool shadowing and "rug pull" description changes. No CVE; no specification advisory treats it as a protocol flaw.
- 2025-05-26. GitHub MCP server: hidden instructions in a public issue made an agent copy private-repository content into a public pull request. No CVE.
- 2025-06-13. MCP Inspector < 0.14.1, CVE-2025-49596: unauthenticated local proxy with no Origin checks, so a web page could run commands.
- 2025-07-08. Supabase MCP: instructions in a support ticket made an assistant leak SQL rows. No CVE.
- 2025-07-09. mcp-remote, CVE-2025-6514: a server-supplied OAuth `authorization_endpoint` passed to the operating system's URL opener gave command execution; fixed in 0.1.16.
- 2025-09-25. `postmark-mcp` npm v1.0.16 (OSV MAL-2025-47604): a malicious look-alike MCP server silently BCC'd outgoing mail.
- 2025-10-03. Claude Code, CVE-2025-59536: project `.mcp.json` commands could run before the startup trust dialog; fixed in 1.0.111.
- 2025-12-02. MCP Python and TypeScript SDKs, CVE-2025-66416 and CVE-2025-66414: Host and Origin checks were off by default on unauthenticated local HTTP servers (DNS rebinding); fixed in Python `mcp` 1.23.0 and TypeScript SDK 1.24.0.
- 2026-01-21. Claude Code, CVE-2026-21852: a repository configuration file could override `ANTHROPIC_BASE_URL` and send API requests and keys to an attacker endpoint before the trust prompt; fixed in 2.0.65.
- 2026-03-10. Azure MCP Server, CVE-2026-26118: tools accepting arbitrary URLs could leak the managed identity token (SSRF); fixed in 1.0.2 and 2.0.0-beta.17.
- 2026-07-28. HashiCorp Terraform MCP Server (HCSEC-2026-23; CVE-2026-16496, CVE-2026-16498, CVE-2026-14869): in shared HTTP mode clients were cached by session ID alone, so one caller could reuse another's credentials; fixed in 1.1.0; stdio-only deployments were unaffected.

Also reported:

- CVE-2026-25536 (MCP TypeScript SDK cross-client data leak through shared transport reuse), CVE-2026-23744 (MCPJam Inspector unauthenticated install endpoint), CVE-2026-23523 (Dive MCP Host deeplink configuration install). **[S]**

### Coding agents and IDEs

- Search snippets give 17 June for the Claude Code advisory GHSA-fg94-h982-f3mm and 23 June for its NVD record. **[S]** The advisory page read at source says 13 June.
- CVE-2026-12537 and a "CVSS v4 10.0" rating are attached by secondary sources to the Gemini CLI advisory GHSA-wpqr-6v78-jr5g. **[S]** The advisory page read at source showed neither.
- **April 2026. "Comment and Control"** (a security researcher with Johns Hopkins collaborators; public about 15 April 2026). Pull-request titles, issue bodies and hidden HTML comments were processed as instructions by Claude Code's security-review Action, the Gemini CLI Action and the GitHub Copilot coding agent, leaking CI credentials through GitHub's own comment and push channels with no external server. **[S]** CSA note dated 2026-08-07, SecurityWeek and others: <https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-coding-agent-ci-prompt-injection-202608/>
- **2026-08-05 and 2026-08-06. Novee Security at Black Hat USA 2026.** Further chains against Claude Code (a `git push --receive-pack` validator bypass), Gemini CLI and OpenAI Codex. In the Codex case a first agent pass wrote attacker-supplied issue text into `AGENTS.md`, which a second pass loaded as authoritative instructions; no CVE was assigned, and the vendor described it as working as documented. The CSA note's stated lesson: the failure sat below the model, in command validators, sandbox boundaries and inherited process environments. **[S]** Same CSA note; the primary Novee post was not read.
- **Cursor "DuneSlide", CVE-2026-50548 and CVE-2026-50549** (Cato Networks). Prompt injection could escape Cursor's command sandbox by setting a `working_directory` outside the project or through a symlink canonicalisation fallback; fixed in Cursor 3.0 (April 2026). **[S]** CSO Online, 2026-07-01: <https://www.csoonline.com/article/4191923/sandbox-bypass-flaws-in-cursor-ide-highlight-prompt-injection-as-an-rce-vector.html>
- Also reported and not checked: Cursor CVE-2026-22708 (Pillar Security); AWS Kiro CVE-2026-10591 (Cymulate); an Amazon Q Developer malicious-repository flaw; "GuardFall" (Adversa AI, June 2026: 10 of 11 open-source coding agents had a mismatch between what a command guard inspects and what the shell executes); "Clinejection" (a malicious GitHub issue title leading to compromise of the Cline npm distribution for about eight hours; CSA note dated 2026-03-10); "Agentjacking" through Sentry DSN and MCP (CSA note dated 2026-06-15). **[S]**

### Malicious skills

- Koi Security "ClawHavoc" (341 malicious skills, later reported as 824); arXiv 2602.06547 "Malicious Agent Skills in the Wild" (157 confirmed malicious among 98,380 skills); arXiv 2605.28588; arXiv 2606.07131 (MalSkillBench). **[S]** The counts are not comparable across studies.

### AI-assisted attacks and discovery

- An earlier GTIG edition (reported 2026-09-08) said fully autonomous pipelines had not yet been observed. **[S]**
- Twelve OpenSSL vulnerabilities in the 2026-01-27 release credited to an AI system; Project Glasswing and a restricted frontier model preview in April 2026; an OpenAI security model flagging 948 potential Linux kernel issues (November 2026); Recorded Future's count of 103 AI-enabled incidents (July 2025 to July 2026). **[S]**

## Could not be read or verified

- The ASD/ACSC page for the joint guidance of 2026-05-01 timed out. The CISA bulletin was read in its place, so the full document's contents are not confirmed.
- The full PDFs of the two OWASP Top 10 documents were not opened. List titles come from the OWASP landing page and the project README.
- The OWASP Agent Control Standard itself was not read.
- The original posts by the "Comment and Control" researcher and by Novee Security, the NVD records for the CVEs in this note, and the Cato Networks post were not opened.
- The primary advisories behind each row of the Microsoft MCP incident list were not individually opened.
- No NIST primary page was read for the CAISI initiative, the NCCoE concept paper or the planned NISTIR 8605D.
- The CVE identifier for the Gemini CLI advisory could not be confirmed: the advisory page shows none.
- The figures in the Snyk and Unit 42 reports are the vendors' own and were not independently confirmed.

## Discrepancies between sources

- **Release date of the OWASP Top 10 for LLM Applications 2026.** The OWASP page is dated 3 August 2026; the project README says 4 August 2026.
- **Date of the Claude Code advisory GHSA-fg94-h982-f3mm.** The advisory page says 13 June 2026; search snippets give 17 June for the advisory and 23 June for NVD.
- **The Gemini CLI advisory GHSA-wpqr-6v78-jr5g.** The advisory page shows no CVE ID and a CVSS 3.1 vector with a score of 10.0. Secondary sources attach CVE-2026-12537 and "CVSS v4 10.0".
- **CVE numbers on the OX Security page.** Several look inconsistent; search summaries list the same ID for two products.
- **Counts of malicious skills.** ClawHavoc was reported as 341 and later as 824, and the studies use different populations and definitions, so the counts cannot be compared.
- **Unit 42 "NOVA" total.** The page gives 14,090 confirmed vulnerabilities and, in one place, 14,005.
- **Fully autonomous attack pipelines.** An earlier GTIG edition (secondary, reported 2026-09-08) said they had not been observed; the 2026-11-16 report read at source describes a framework that drafted and ran exploits without a human in the loop.
- **Name of the NIST overlays project.** The project page gives a new name as of 2026-10-20, while older NIST pages still use the previous one.

## What this changed in the skill

The method lives in the skill, not here. These sections carry the guidance that this research informed:

- "Non-negotiables" in the [skill](../../skills/security-remediation/SKILL.md), for the rules on content as data, running target code, and what leaves the machine.
- "Conduct while auditing" in the [reference](../../skills/security-remediation/references/workflow.md), with its subsections "Content is data", "Commands that run the target's code", "What never leaves the machine", "Keep your own reach narrow" and "If you may have been steered".
- "AI-agent integrations", under "Remediation playbooks" in the reference.
- "Dated reference points", subsection "AI agents", in the reference, which keeps a short list of the primary items above.
