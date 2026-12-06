# Cryptography, TLS/PKI and post-quantum: research note

Gathered 2026-12-03, describing the state as of that date. Read the [README](README.md) first: it explains the evidence markers, how the material was gathered, and why every item must be re-verified at its source before anyone relies on it. The events of 2026-11-30 to 2026-12-03 were days old when this was written, and details may since have been corrected.

## Follow-up on 2026-12-06

OpenAI and Anthropic say each lab privately reported mathematical weaknesses to the US government, which referred to those findings on December 2. The labs name no affected algorithm. They say the findings leave NIST’s post-quantum standards unaffected and pose no immediate public threat. Both labs moved their own migration targets to the first half of 2027, with critical systems scheduled earlier. An operator should record which legal, contractual or service-specific date applies to its own system. **[V-vendor]** [December 5 joint statement](https://openai.com/index/joint-statement-recent-advances-cryptography/)

The labs distinguish that disclosure from Anthropic’s public lattice papers. The authors describe a theoretical result that remains impractical at the standardized ML-KEM and ML-DSA parameters. CIRG’s November 30 assessment recommends continuing migration. Sources read on December 6 were the authors’ overview and CIRG’s assessment. The earlier evidence markers below retain their original dates. **[V]** [Lattice research overview](https://github.com/anthropics/formal-math/blob/main/lattices/README.md) · [CIRG assessment](https://cirg.org/statements/1/)

The NSA hub links guidance for National Security Systems and questions for vendors. NIST IR 8547 describes the transition for key establishment and signatures. The NCCoE project covers both inventory and compatibility across implementations. **[V]** [NSA resource hub](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cryptography-Resource-Hub/) · [NIST IR 8547, final](https://csrc.nist.gov/pubs/ir/8547/final) · [NCCoE migration project](https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc)

## Summary as of 2026-12-03

On 2026-12-02 three United States agencies issued a joint statement saying that AI companies had disclosed discoveries affecting the security of some cryptography in use, and that these advances do not present an immediate and widespread threat to it. That statement, a two-sentence industry statement of the same day, and a United Kingdom statement of the day before were read at source; a same-day NSA press release and advisory could not be read at any primary source and are known only from press reports. The only published technical results found are a theoretical quantum algorithm against the lattice problems under ML-KEM and ML-DSA, impractical at deployed sizes, and July 2026 results on a non-deployed candidate and reduced-round ciphers. No source read reports a break of RSA, elliptic-curve cryptography, AES, ML-KEM or ML-DSA at deployed parameters, and no authority read orders emergency key rotation. Separately, NIST's transition report became final in October 2026, hybrid post-quantum key agreement for TLS 1.3 became an RFC in August 2026, and public TLS certificate lifetimes are on a schedule to fall to 47 days by 2029. Whether the government wording refers only to the published work or also to undisclosed findings is not established.

## What was read at the primary source

All items in this section were read at the publisher's own page or document on 2026-12-03 through a page-fetch extract. Short phrases in quotation marks are as the researcher recorded them; re-read the source before quoting.

### The 2026-11-30 to 2026-12-02 sequence

- **2026-07-28. Anthropic, "Discovering cryptographic weaknesses with Claude".** An attack on HAWK (a NIST additional-signature candidate, not deployed; the HAWK-256 key-recovery cost is stated as falling from 2^64 to 2^38), an improved attack on 7-of-10-round AES-128 (chosen-plaintext, impractical), and smaller results on reduced-round or non-mainstream primitives. The page states that no production software needs to change and that the HAWK attack does not affect lattice cryptography in general. **[V-vendor]** <https://www.anthropic.com/research/discovering-cryptographic-weaknesses>
- **2026-12-01. Cloudflare, "Post-quantum cryptography is still safe".** Describes the lattice result published on 2026-11-30 as a "galactic algorithm". Estimates an attack on ML-DSA at roughly 2^x operations with x > 1,000 against a 2^128 target, needing billions of logical qubits. Says it is orders of magnitude slower than the best known classical attacks at real parameters. Says nothing indicates a practical threat to RSA, elliptic curves or lattices from the rumours. Reports that 73% of human traffic to its network is post-quantum encrypted. A 2026-12-03 update says Cloudflare moved its full post-quantum target from 2029 to 2027. **[V-vendor]** <https://blog.cloudflare.com/pq-is-still-safe/>
- **2026-12-01. United Kingdom NCSC statement** (attributed to its chief technology officer). The work is "significant theoretical work" describing a theoretical quantum attack whose resource needs are far beyond any realistic future computer. It does not threaten standardised, deployed ML-KEM and ML-DSA. NCSC advice is unchanged: keep migrating on the published timelines (the statement names 2031 for high-priority systems), build visibility of data, assets and suppliers, and build cryptographic agility. RSA is not mentioned. **[V]** <https://www.ncsc.gov.uk/news/ncsc-statement-on-recent-post-quantum-cryptography-research>
- **2026-12-02. United States joint statement by ONCD, NSA and CISA, "Joint Statement on Recent Advances in Cryptographic and Cybersecurity Capabilities".** **[V]** Read in full from the White House PDF <https://www.whitehouse.gov/wp-content/uploads/2026/12/Encryption-Statement.pdf> and the CISA page <https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities>
  - What the statement says:
    - Frontier AI models from US companies (the statement's term is "Super Intelligence (SI)") have solved some previously unsolved mathematics problems, with "real implications" for cryptographic systems.
    - "American SI companies have disclosed discoveries that impact the security of some cryptography currently in use."
    - "Our current assessment, in consultation with these technology companies, is that recent SI advances do not present an immediate and widespread threat to that cryptography."
    - Industry and government should "expeditiously upgrade our digital infrastructure and cybersecurity capabilities". EO 14412 is cited, and the Administration says it has "further accelerated" that effort.
  - What the statement does not say:
    - It names no algorithm, protocol, product or key size.
    - It does not say whether any discovery is classical or quantum. The word "quantum" appears only in the description of EO 14412.
    - It does not say whether anything is being withheld.
    - It gives no instruction to rotate keys, revoke certificates or disable any algorithm.
    - It sets no deadlines.
  - Audience: general (industry, critical-infrastructure providers, government). It is not addressed to National Security Systems specifically.
- **2026-12-02. Joint industry statement** supporting the US government guidance "urging organizations to move to the algorithms in the NIST PQC standards and to accelerate the migration as soon as possible". It is two sentences long, names no vulnerability, algorithm or deadline, and links to the CISA statement. **[V]** <https://www.anthropic.com/news/joint-statement-post-quantum-cryptography> and <https://openai.com/index/joint-statement-post-quantum-cryptography/> . The two copies differ in the signatories listed; see "Discrepancies between sources".

### NIST standards and transition timeline

- **August 2024.** FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) were finalized. **[V]** Restated in IR 8547 final and on the CSRC post-quantum project page, last updated 2026-12-02: <https://csrc.nist.gov/projects/post-quantum-cryptography>
- **October 2026 (NIST news item dated 2026-10-27). NIST IR 8547, "Transition to Post-Quantum Cryptography Standards", published in final form.** **[V]** The PDF was read: <https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf> ; news item: <https://www.nist.gov/news-events/news/2026/10/nist-report-provides-guidelines-transition-post-quantum-cryptography> . Content read in the PDF:
  - NIST "will deprecate quantum-vulnerable public-key cryptography after 2030 and disallow its use under NIST standards and guidelines after 2035." Tables 2 and 4 apply "Deprecated after 2030 / Disallowed after 2035" to ECDSA and RSA (>= 112 bits), EdDSA (>= 128 bits), and to DH/MQV and RSA key establishment. This is a change from the 2024 draft, which deprecated only the 112-bit strengths after 2030.
  - The 2030-2035 window "does not alter the earlier deadlines" for federal high value assets and high impact systems: post-quantum key establishment by 2030-12-31 and post-quantum digital signatures by 2031-12-31 (EO 14412 and OMB M-26-15), with the same priority for "systems that protect data expected to remain mission-sensitive in 2030". Agencies must support TLS 1.3 no later than 2030-01-02.
  - Harvest-now-decrypt-later is given as the reason key establishment comes first. "While signatures are not vulnerable to HNDL attacks, transitioning to post-quantum signatures is also urgent due to the longer duration and greater complexity".
  - A timing rule is stated: start before X (how long data must stay secret) plus Y (time to migrate) exceeds Z (time until a cryptanalytically relevant quantum computer).
  - "Organizations should treat the migration to PQC as a current operational priority, beginning with cryptographic inventories, migration planning, and early deployments".
  - Hybrid: NIST "will accommodate the use of a hybrid key-establishment mode and dual signatures in FIPS 140 validation when suitably combined with a NIST-approved scheme". A composite key establishment can be validated as long as at least one input is from an approved scheme "even if other inputs are disallowed". Hybrids are described as usually temporary and as adding complexity.
  - ML-KEM-768 is the recommended default parameter set. HQC: "A FIPS that specifies HQC-KEM is under development." For a FALCON-derived signature (FN-DSA), NIST "is developing a FIPS". Neither was final as of October 2026.
  - 112-bit symmetric standards are disallowed in 2030. SHA-1 is disallowed in FIPS-validated modules after 2030. Symmetric primitives with >= 128-bit classical security are considered to meet at least Category 1.
  - TLS guidance including hybrid key exchange will come in the next revision of SP 800-52.

### United States federal policy

- **2026-06-22 (Federal Register 2026-06-25). Executive Order 14412, "Securing the Nation Against Advanced Cryptographic Attacks".** High value assets and high impact systems (excluding National Security Systems) are to use post-quantum cryptography for key establishment by 2030-12-31 and for digital signatures by 2031-12-31. Agencies name a migration lead within 30 days. A NIST pilot starts within 180 days and completes by 2027-12-31. A FAR Council proposed rule would require covered contractors to comply with applicable post-quantum FIPS by 2030-12-31. CISA guidance on minimum elements of a cryptographic bill of materials is due within 270 days (about 2027-03-19, the researcher's arithmetic). Sector risk management agencies are to help critical-infrastructure operators plan. **[V]** <https://www.whitehouse.gov/presidential-actions/2026/06/securing-the-nation-against-advanced-cryptographic-attacks/>
- **2026-06-24. OMB Memorandum M-26-15, "Execution of the Migration to Post-Quantum Cryptography".** **[V-partial]** The date, title and key requirements are confirmed through the citations in NIST IR 8547. The memorandum PDF itself was not read: <https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf>

### Other national timelines

- **2025-03-20 (page metadata modified 2026-08-03). United Kingdom NCSC, "Timelines for migration to post-quantum cryptography".** By 2028 define goals and build an initial plan; by 2031 carry out the highest-priority migrations; by 2035 complete migration. **[V]** <https://www.ncsc.gov.uk/guidance/pqc-migration-timelines> . Reaffirmed unchanged on 2026-12-01 (see the NCSC statement above).
- **June 2025 (page updated 2026-11-25). EU Coordinated Implementation Roadmap, adopted by Member States.** All Member States start transitioning by the end of 2026; high-risk use cases no later than the end of 2030. The page also lists an EU "Quantum Act" proposal adopted in November 2026. **[V]** <https://digital-strategy.ec.europa.eu/en/policies/post-quantum-cryptography>

### IETF status

- **August 2026. RFC 10024** (Standards Track), "Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3". X25519MLKEM768 (0x11EC, Recommended = Y), SecP256r1MLKEM768 (0x11EB, N), SecP384r1MLKEM1024 (0x11ED, N). It marks the old Kyber draft code points deprecated. **[V]** <https://www.rfc-editor.org/rfc/rfc10024.html>
- **August 2026. RFC 10042** (Informational): ML-KEM hybrid key exchange for SSH (mlkem768x25519-sha256). **[V]** <https://datatracker.ietf.org/doc/draft-ietf-sshm-mlkem-hybrid-kex/>
- **2026-09-11. ML-DSA in TLS 1.3 (draft-ietf-tls-mldsa-06).** Informational, in the RFC Editor queue, "blocked: Stream Hold". Code points 0x0904-0x0906 with Recommended = N. Not yet an RFC. **[V]** <https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/>

### Library, operating system, browser and provider defaults

- **2025-04-08. OpenSSL 3.5.0 (LTS).** "The default TLS keyshares have been changed to offer X25519MLKEM768 and X25519". Default supported groups include and prefer hybrid post-quantum KEM groups. It adds ML-KEM, ML-DSA and SLH-DSA. **[V]** <https://openssl-library.org/news/openssl-3.5-notes>
- **OpenSSH.** **[V]** <https://www.openssh.org/releasenotes.html> and <https://www.openssh.org/pq.html>
  - 9.0 (April 2022): hybrid post-quantum key agreement by default (sntrup761x25519). 9.9 adds mlkem768x25519-sha256. 10.0 (2025-04-09) makes it the default, disables finite-field DH in sshd by default, and removes DSA.
  - 10.1 (2025-10-06): ssh warns when a non-post-quantum key agreement is negotiated ("connection is not using a post-quantum key exchange algorithm ... may be vulnerable to 'store now, decrypt later' attacks"). This is controlled by `WarnWeakCrypto` (default on). The per-host suppression example on the project page is `Match host ...` with `WarnWeakCrypto no-pq-kex`.
  - 10.4 (2026-07-06): experimental composite ML-DSA-44 + Ed25519 signatures. 10.6 (2026-10-06): the hybrid `ssh-mldsa44-ed25519` signature algorithm is enabled; sshd gains `WarnWeakCrypto` (default on) and logs clients using non-post-quantum key agreement. 10.6p2 (2026-11-05): that algorithm is allowed for CA signatures.
  - The warning concerns key agreement. The project page states that there is no store-now-decrypt-later risk for signatures; classical host and user keys do not trigger it.
- **February 2026. Go 1.26.** "The hybrid SecP256r1MLKEM768 and SecP384r1MLKEM1024 post-quantum key exchanges are now enabled by default" (disable through `Config.CurvePreferences` or `GODEBUG=tlssecpmlkem=0`). New `crypto/hpke` with post-quantum hybrid KEMs. **[V]** <https://go.dev/doc/go1.26>
- **Cloudflare.** Over 65% of human traffic was post-quantum encrypted on 2026-04-07, and 73% on 2026-12-01. The full post-quantum target (including authentication) was set to 2029 on 2026-04-07 and moved to 2027 according to the 2026-12-03 update. **[V-vendor]** <https://blog.cloudflare.com/post-quantum-roadmap/> and <https://blog.cloudflare.com/pq-is-still-safe/>
- **2026-03-25. Google** announced a company-wide post-quantum migration target of 2029, prioritising authentication services, and states that encryption is at risk today only through store-now-decrypt-later. **[V]** <https://blog.google/innovation-and-ai/technology/safety-security/cryptography-migration-timeline/>

### WebPKI and certificate lifetimes

- **2025-04-11. CA/Browser Forum ballot SC-081v3 passed** (issuers 25 yes, 0 no, 5 abstain; Apple, Google, Microsoft and Mozilla voted yes). Reductions run from March 2026 to March 2029, ending at a 47-day maximum validity, 10-day reuse of domain and IP validation, and 398-day reuse of subject identity. **[V]** <https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/>
- **2029-03-15.** The 47-day endpoint of that schedule. **[V]** via <https://letsencrypt.org/docs/cert-lifetimes/> . The intermediate steps are secondary; see below.
- **Let's Encrypt schedule.** 2026-05-13: the `tlsserver` profile issues 45-day certificates. 2027-02-10: the default profile moves to 64 days with 10-day authorization reuse. 2028-02-16: the default moves to 45 days with 7-hour authorization reuse. Six-day certificates are optionally available to all subscribers. Advice: use ACME Renewal Information (ARI); without ARI, renew at about two thirds of lifetime; a hard-coded 60-day interval will fail; monitor for missed renewals. DNS-PERSIST-01 validation is expected in 2026. **[V]** <https://letsencrypt.org/2025/12/02/from-90-to-45> and <https://letsencrypt.org/docs/cert-lifetimes/>
- **Chrome post-quantum authentication.** A "Chrome Quantum-resistant Root Program" built on Merkle Tree Certificates exists. **[V-partial]** The page was read and has no dates on it: <https://googlechrome.github.io/chromerootprogram/>

### Quantum resource estimates that moved timelines

- **2026-03-30. Google Quantum AI.** ECDLP-256 circuits (under 1,200 logical qubits and under 90 million Toffolis, or under 1,450 and under 70 million). The blog post (2026-03-31) estimates fewer than 500,000 physical superconducting qubits and "a few minutes". The circuits were withheld and a zero-knowledge proof was published in their place. It describes a hypothetical future machine; nothing is currently broken. **[V]** for the blog: <https://research.google/blog/safeguarding-cryptocurrency-by-disclosing-quantum-vulnerabilities-responsibly/> . The paper (arXiv:2603.28846) is secondary; see below.
- **2026-03-30. arXiv:2603.28627** (authors from Oratomic, Caltech and Berkeley). Shor's algorithm at cryptographically relevant scale with as few as about 10,000 reconfigurable neutral-atom qubits; a P-256 discrete log in a few days with 26,000 physical qubits; RSA-2048 one to two orders of magnitude longer; substantial engineering remains. It is a preprint. **[V]** for the abstract: <https://arxiv.org/abs/2603.28627>
- These preprints are the stated reason that Google (2026-03-25) and Cloudflare (2026-04-07) pulled their targets to 2029 and raised the priority of post-quantum authentication. **[V]** in both blogs above.

### Inferences drawn from the primary items

These are the researcher's reading, stated as such. No source states them in this form, and they also draw on the secondary reports below.

- Established at primary sources: three US agencies say AI-company disclosures affect "some cryptography currently in use" and that there is no "immediate and widespread threat"; the UK NCSC says its advice is unchanged; Cloudflare's analysis says the published lattice result is impractical by an enormous margin.
- The only published technical results are (a) a theoretical quantum algorithm against the lattice problems under ML-KEM and ML-DSA, impractical at deployed sizes, and (b) the July 2026 results on a non-deployed candidate and reduced-round ciphers. No published result breaks RSA, ECDH or ECDSA, AES, ML-KEM or ML-DSA at deployed parameters.
- Not established: whether the government wording refers only to the published work or also to undisclosed findings. The statement neither specifies nor rules out a classical result. A forwarded message that says "RSA is broken" or "PQC is broken" goes beyond every primary source that was read.
- The practical direction from every authority read is the same and is not new: continue and speed up migration to the NIST post-quantum standards, starting with inventory, and build agility. None says to stop deploying ML-KEM or ML-DSA, and none orders emergency rotation.
- No source reports a quantum computer factoring anything of cryptographic size. Official dates (NIST 2030 and 2035; NCSC 2028, 2031 and 2035) did not change because of the resource estimates; the US acceleration came through EO 14412.
- A recurring pattern in the exaggerated claims: a real or semi-real paper, a headline that swaps the subject (lattices become "RSA", "asymptotic" becomes "broken"), and a call for immediate drastic action that no authority made.

## Reported by secondary sources only

Nothing in this section was read at its primary source. Where the primary was blocked, that is stated here and repeated in the next section.

### The 2026-11-30 to 2026-12-02 sequence

- **About 2026-11-16 to 2026-11-30. The RSA rumour.** Rumours spread on social media that an AI lab had broken RSA-2048 classically. A newly formed Cryptography Incident Review Group (CIRG, 21 cryptographers) had posted that a statement was forthcoming. A high-profile account amplified the RSA claim. Germany's BSI told Reuters on 2026-11-30 that it was reviewing the "unsubstantiated" claims. No factored RSA-2048 modulus or paper was ever produced. **[S]** BleepingComputer, 2026-12-01: <https://www.bleepingcomputer.com/news/security/anthropic-cryptography-disclosure-draws-backlash-after-rsa-panic/> ; MIT Technology Review, 2026-12-01: <https://www.technologyreview.com/2026/12/01/1150237/anthropics-bombshell-cryptography-breakthrough-is-kind-of-fine-actually/>
- **2026-11-30 (evening, US). Anthropic's lattice papers.** Anthropic published four theoretical papers on lattice cryptography plus a Lean formalization. The headline result is a quantum algorithm for Module-LWE (which underlies ML-KEM and ML-DSA) and Module-SIS (which underlies ML-DSA) that is asymptotically faster than known methods only at parameter sizes far larger than those deployed. Anthropic statements as carried by the two press reports above: the results "do not have practical, real-world consequences for today's security systems"; they "lower our long-term confidence in structured lattices"; ML-KEM and ML-DSA remain "two of the strongest public key algorithms available"; migration to post-quantum cryptography should continue. Reported as shared with independent cryptographers on 2026-11-16 and with the US government before publication. **[S]** for Anthropic's own text. The primary, <https://github.com/anthropics/formal-math/tree/main/lattices>, is **[U]**: the fetch was refused.
- **2026-12-01. CIRG statement 1.** The resources for the attack are "galactic"; the group expects the attack to be improved; it recommends continuing post-quantum migration because delay prolongs reliance on RSA and ECC. **[S]** Quoted by MIT Technology Review and BleepingComputer. The primary, <https://cirg.org/statements/1/>, is **[U]**.
- **2026-12-02. NSA press release "NSA Advises Immediate Transition to Post-Quantum Cryptography to Protect National Security Systems" and Cybersecurity Advisory "Immediate Actions to Push Toward Post-Quantum".** Both are **[U]** at the primary source: the nsa.gov article (number 4662430) and <https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF> returned 403. Everything below is **[S]**, known from a forwarded copy and press reports, and consistent across The Register, The Hacker News and AFCEA Signal: <https://www.theregister.com/security/2026/12/02/nsa-pushes-post-quantum-cryptography-but-quantum-computers-not-the-cause/5314095> ; <https://www.afcea.org/signal-media/emerging-edge/nsa-calls-immediate-push-toward-post-quantum-cryptography> ; <https://thehackernews.com/2026/12/nsa-urges-immediate-post-quantum.html>
  - Addressed to owners, operators and vendors of National Security Systems (NSS), not to organizations generally.
  - Says that frontier AI companies worked with the US government to responsibly disclose recent discoveries that affect the security of some cryptographic systems in use. Also restates harvest-now-decrypt-later collection.
  - Press-release actions as reported: prioritise CNSA 2.0 now and require it in every new acquisition; inventory where public-key encryption, digital signatures and firmware validation are relied on; plan the upgrade or replacement of equipment that cannot transition; design for cryptographic agility; keep detecting and reporting quantum-vulnerable systems. Firmware signatures and hardware roots of trust are singled out because they are hard to change once fielded, so quantum-resistant protection should be built in at purchase.
  - Advisory interim steps as reported (described as six steps): move TLS services to TLS 1.3 and enable approved post-quantum settings where supported; stand up certificate authorities and trust roots that handle the new algorithms and reissue certificates that depend on deprecated ones; apply vendor updates that enable post-quantum cryptography; isolate systems that cannot be upgraded and monitor traffic for weak cryptography; use CNSA 1.0 as an interim where CNSA 2.0 is not yet possible.
  - The reports do not say that the NSA documents name any broken algorithm or specify a classical attack. That absence could not be confirmed at the primary source.
  - "NSA Post-Quantum Cryptography Resource Hub": **[S]/[U]**. Reported as launched in October 2026. The closest URL found is <https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/> (403 to the fetcher). The exact hub URL is unconfirmed.
- **2026-12-05. Both NSA documents read at the primary source.** **[V]**, read in a browser on 2026-12-05 with the repository owner observing; nsa.gov and media.defense.gov still refuse automated requests. This entry is added beside the one above, whose markers are left as they were written. Press release: <https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/>, dated Dec. 2, 2026. Advisory: the PDF linked above, 7 pages, "PP-26-4956 | December 2026 Ver 1.0", SHA-256 of the copy read `5a77407358a0a585ac3821895e3aeba12503cc3f55a0ee152f4c0d1ebbce786a`.
  - Confirmed against the reports above: the release is addressed to National Security Systems owners, operators and vendors; its six listed actions match the reported ones (inventory dependencies; prioritise quantum-resistant firmware signatures and hardware roots of trust; specify CNSA 2.0 in acquisitions; plan the transition of fielded equipment including hardware replacement; ensure cryptographic agility; track and report quantum-vulnerable systems); it restates collection now for decryption later.
  - Neither document names a broken algorithm or describes an attack. This was reported but unconfirmed before.
  - Differs from the reports: the release's sentence reads "Frontier SI companies have engaged with the U.S. government to responsibly disclose recent discoveries that impact the security of some cryptographic systems currently in use", with "SI" where the press wrote "AI". The advisory's purpose statement speaks of NSA's "cybersecurity and super intelligence (SI) missions".
  - The advisory has six numbered actions, and the first is the inventory, which the reported list above leaves out: (1) inventory where cryptography is used; (2) move TLS services to TLS 1.3 with approved profiles, enabling post-quantum settings where available and, if a hybrid key exchange is needed, following IETF RFC 10024; (3) stand up post-quantum certificate authorities and roots of trust; (4) replace or reconfigure certificates, PKI and code signing; (5) update software and firmware to enable post-quantum cryptography; (6) triage systems that cannot be upgraded and add live detection of weak cryptography, with CNSA 1.0 as a possible interim. An appendix tabulates CNSA 2.0 and CNSA 1.0 algorithms.
  - The advisory says its actions should be part of an effort "in line with Executive Order 14412", and cites "CNSA 2.0 and Quantum Computing FAQ. October 2026" at a URL ending `CSI_CNSA_2.0__FAQ_v2.2.PDF`. That FAQ itself was not read. A version 2.2 would be newer than the version 2.1 recorded under "NSA CNSA 2.0" below.
  - The release links a "Post-Quantum Cryptography Resource Hub" under "Related Links". Its address was not followed or recorded.
- **2026-12-02. Australian Signals Directorate.** Reported to have advised continuing and, for high-risk cases, accelerating the transition and building algorithm agility. **[S]** <https://thehackernews.com/2026/12/nsa-urges-immediate-post-quantum.html>
- **Industry statement signatories.** Press reports list eight signatories, without Meta. **[S]** See "Discrepancies between sources".

### NIST and US federal policy

- **2025-03-11.** HQC selected as a fifth algorithm; a draft planned about a year later; final expected 2027. **[S]** <https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption>
- The phase structure and plan due dates of OMB M-26-15, as reported by vendors. **[S]**

### NSA CNSA 2.0 (National Security Systems only)

- CNSA 2.0 FAQ v2.1 dated December 2024; new NSS acquisitions CNSA 2.0 compliant from 2027-01-01 unless otherwise noted; equipment that cannot support CNSA 2.0 phased out by 2030-12-31; "exclusively use" milestones in 2030 and 2033 by product class; all NSS quantum-resistant by 2035. A v2.2 FAQ (October 2026) is reported by one vendor blog only and is unconfirmed. **[S]** The NSA PDFs were not reachable. Sources: <https://postquantum.com/security-pqc/nsa-cnsa-2-0-faq-v2-1-update/> ; original FAQ path <https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/1/CSI_CNSA_2.0_FAQ_.PDF>
- CNSA 2.0 specifies pure ML-KEM-1024 and ML-DSA-87 and applies to NSS. It is not a mandate for commercial systems. **[S]** The researcher records this as general knowledge consistent with the above, not re-read.

### Other national timelines

- The EU roadmap's "as far as feasible by 2035" target. **[S]** It was not on the page that was read.

### IETF status

- **2026-09-17. Pure ML-KEM in TLS 1.3 (draft-ietf-tls-mlkem-11).** Informational, in the RFC Editor queue, not yet an RFC. **[S]** Search snippet of the datatracker: <https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/>
- **October 2025. RFC 9881** (Proposed Standard): ML-DSA algorithm identifiers for X.509. **[S]** <https://www.rfc-editor.org/info/rfc9881>

### Library, operating system, browser and provider defaults

- X25519MLKEM768 on by default since Go 1.24, and ML-DSA signatures in TLS in the Go 1.27 draft notes. **[S]**
- Browsers: hybrid ML-KEM key agreement on by default in Chrome 131+, Firefox 132+ (desktop) and Safari 26+; no post-quantum signature support yet. **[S]** Cloudflare documentation seen through a search snippet: <https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/>
- AWS: ML-KEM hybrid TLS on by default across several service endpoints from April 2026. **[S]** <https://aws.amazon.com/security/post-quantum-cryptography/aws-pq-readiness-confidentiality/>
- Windows: hybrid ML-KEM TLS 1.3 groups are available on recent Windows 11 builds but are not enabled by default; an administrator must enable them. **[S]** <https://techcommunity.microsoft.com/blog/post-quantum-crypto-tech-blog/windows-tls-1-3-and-post-quantum-crypto-faq/4556389>

### WebPKI and certificate lifetimes

- Intermediate steps of the SC-081v3 schedule: 200 days from 2026-03-15 and 100 days from 2027-03-15, with domain-validation reuse falling on the same dates (200, 100 and 10 days). **[S]** for the 200-day and 100-day steps, from certificate-authority summaries such as <https://www.sectigo.com/blog/200-day-ssl-certificate-expiration-risk>
- **Chrome Root Program.** Public TLS hierarchies are moving to serverAuth-only. The reported policy v1.8 (2026-02-05) dates are 2026-06-15 for newly disclosed subordinate CAs and 2027-03-15 for subscriber certificates, with CA-specific earlier cut-offs. Public certificates will stop being usable for client authentication (mTLS); private PKI is unaffected. **[S]** The policy page was not readable, and sources conflict on the dates. For example: <https://letsencrypt.org/2025/05/14/ending-tls-client-authentication.html>
- **Chrome post-quantum authentication roadmap**, dated 2026-02-27: no immediate plan to add post-quantum X.509 to the existing Chrome Root Store; phases in Q1 and Q3 2027. **[S]** <https://www.chromium.org/Home/chromium-security/post-quantum-auth-roadmap/>

### Quantum resource estimates

- **May 2025.** A Google paper: RSA-2048 in under a week with under one million noisy qubits (the prior estimate was 20 million). **[S]** <https://arxiv.org/abs/2505.15917>
- The Google Quantum AI paper of 2026-03-30, arXiv:2603.28846. **[S]** Only the blog post was read.
- **October 2026.** A vendor claim for a cat-qubit architecture: RSA-2048 with 22,593 physical qubits in 3.14 days. Press release only. **[S]** <https://www.hpcwire.com/off-the-wire/alice-bob-reports-lower-quantum-resource-estimates-for-breaking-rsa-2048/>

### False or exaggerated claims

- A "Cybersecurity apocalypse in 2026" press release for the "JVG" factoring preprint (RSA-2048 in about 11 hours with under 5,000 qubits): toy-scale evidence, a non-peer-reviewed venue, and an undisclosed commercial interest in post-quantum products. **[S]** <https://postquantum.com/security-pqc/cybersecurity-apocalypse-in-2026-jvg/>
- The November 2026 "an AI lab broke RSA-2048" rumour: no artefact was ever produced, and BSI called the claims unsubstantiated. **[S]** as above. What was actually published concerned lattices, was quantum, and was impractical; the NCSC said its advice was unchanged; the US agencies said there was no "immediate and widespread threat" (those three points are in the primary section).

## Could not be read or verified on 2026-12-03

Blocked or refused at the primary source (**[U]**):

- The NSA press release of 2026-12-02 and the NSA Cybersecurity Advisory of the same date. nsa.gov and media.defense.gov returned 403 to the fetcher. Their contents were known only from a forwarded copy and press reports. Update: both were read in a browser on 2026-12-05; see the entry of that date above.
- The NSA post-quantum resource hub, including its exact URL.
- The NSA CNSA 2.0 FAQ PDFs.
- Anthropic's lattice papers and Lean formalization of 2026-11-30. The fetch tool refused github.com.
- CIRG statement 1. The fetch tool refused cirg.org.
- Whether a draft HQC FIPS or the FIPS 206 (FN-DSA) initial public draft has been published. Searches were inconclusive. csrc.nist.gov timed out once during the research.
- The status of ML-KEM in X.509, composite ML-DSA, and FN-DSA certificate documents at the IETF. Not checked.
- OpenSSL 4.0 (2026) exists; its post-quantum-relevant changes were not verified.

Not read or not readable:

- The OMB M-26-15 memorandum PDF.
- The current CA/Browser Forum Baseline Requirements text (not readable).
- The Chrome Root Program policy text (not readable).

Not found or unresolved:

- A separate dated technical post from Google, Microsoft or AWS for 2026-12-02. Search results were thin, and absence is not confirmed.
- The signatory count of the industry statement.
- Whether the US joint statement refers to findings beyond those published.
- Whether the NSA documents name any algorithm or attack model. The press reports do not say that they do, and this could not be checked at source.

## Discrepancies between sources

- **Signatories of the industry statement of 2026-12-02.** The Anthropic-hosted copy, as read, lists Amazon, Anthropic, Apple, Cloudflare, Google, Meta, Microsoft, OpenAI and Oracle (nine). The OpenAI-hosted copy and press reports list eight, without Meta. Re-check both copies before quoting a count or a list.
- **Scope and tone of the two US government documents of 2026-12-02.** The joint statement, read at source, is addressed to a general audience, names nothing and sets no deadline. The NSA release, known only from press reports, is addressed to National Security Systems and is reported to call for an immediate transition. These are different documents with different addressees; the second cannot be used to fill in what the first leaves unsaid.
- **Rumour against record.** Social-media claims of a classical break of RSA-2048 are contradicted by every source read: the published work concerns lattices, is quantum, and is impractical at deployed sizes.
- **NIST IR 8547 draft against final.** The 2024 draft deprecated only the 112-bit strengths after 2030; the final applies "Deprecated after 2030 / Disallowed after 2035" to the listed quantum-vulnerable algorithms at the strengths given above (112 bits and up for ECDSA and RSA, 128 bits and up for EdDSA).
- **Pure algorithms against hybrids.** CNSA 2.0 (secondary) specifies pure ML-KEM-1024 and ML-DSA-87 for National Security Systems. NIST IR 8547 accommodates hybrids and recommends ML-KEM-768 as the default, and RFC 10024 marks only the hybrid X25519MLKEM768 as Recommended.
- **Chrome Root Program dates.** Sources conflict on the dates for the move to serverAuth-only hierarchies, and the policy page could not be read.
- **Cloudflare's full post-quantum target.** Set to 2029 on 2026-04-07 and moved to 2027 in the 2026-12-03 update, so older citations give 2029.
- **CNSA 2.0 FAQ version.** v2.1 (December 2024) is widely reported; a v2.2 (October 2026) appears in one vendor blog only.
- **Quantum resource estimates.** The preprints and vendor claims use different architectures and assumptions (under one million noisy qubits in under a week; about 10,000 to 26,000 neutral-atom qubits; 22,593 cat qubits in 3.14 days; under 5,000 qubits in about 11 hours in the "JVG" preprint, which rests on toy-scale evidence). The research did not reconcile them, and no source reports a quantum computer factoring anything of cryptographic size.

## What this changed in the skill

The method lives in the skill, not here. These sections of the [reference](../../skills/security-remediation/references/workflow.md) carry the guidance that this research informed:

- "Forwarded cryptographic alarms", under "Remediation playbooks".
- "Post-quantum migration".
- "Cryptographic inventory".
- "Legacy protocols".
- "Broken certificate or hostname verification".
- "Dated reference points", subsection "Cryptography", which keeps a short list of the primary items above. It leaves out the contents of the NSA release because that release could not be read at source.
