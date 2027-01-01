<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->
# The agent-identity landscape, counted

The site's landscape page states a number. This is the list behind it, so the number can be checked rather than
believed.

**Method, stated plainly.** Enumerated in **August 2026** from each party's own published material — its site, docs,
repository, specification, or its entry in a funder's public directory. Every row carries the link it was read from.
Where a claim could not be traced to a primary source it was dropped rather than softened; where a first pass
overstated a capability, an adversarial second pass corrected it and the correction stands. The file was re-checked
for changes on **12 November 2026**: a sweep for items dated 28 October to 12 November, with closer checks of the
Agent Name Service and the Personal Agent Protocol. Three items found on 13 November outside any sweep have their
own section. The August rows were not each re-read. The counts table stays the
August floor, the file's convention; items found later, and corrections to the August rows, are listed in the dated
sections below the tables.

**This is a self-made enumeration, not a census.** No authoritative census exists — in February 2026 NIST's own
concept paper asked the public which standards were being used for AI-agent identity, because it could not
enumerate the field either. Treat every count here as a **floor**, not a total.

**What it is not.** This is not a comparison, a ranking, or a scorecard, and nothing here says these projects are
bad. Most solve a real problem, well. The point is narrower and structural: nearly all of them issue identity to
agents their own customer already controls, and none is a non-profit *operating* cross-vendor verification and
revocation for AI agents. That is an observation about the shape of the field, not a judgement on anyone in it.

| Counted in August 2026 (table rows) | Value |
|---|---|
| Efforts listed (at most 120 distinct; see *Corrections to the August table* under [Changes since 28 October](#changes-since-28-october-checked-12-november-2026)) | **130** |
| Single-vendor commercial products | **88** |
| Standards bodies / specifications | **22** |
| Consortia | **2** |
| Non-profit or neutral bodies (at most 9 distinct) | **11** |
| Non-profits **operating** cross-vendor verification and revocation **for AI agents** (for companies there is one, see [Added 31 December](#added-31-december-2026)) | **0** |

The last row is the one that matters, and it is the reason this file exists. Every non-profit below publishes a
specification or code, convenes a working group, or hosts a project. None of them runs the thing it describes. One
change since August: the Agent Name Service (ANS) launched as a Linux Foundation project on 10 November 2026. The
project publishes specifications and code and runs no registry, log or status service. The production ANS registry,
log and status service that its software points to are run by GoDaddy, a commercial company. Since 16 December 2026
the project's list of known registries also names Porkbun, a second company, with a log of its own. The count stays at
zero (see [Changes since 28 October](#changes-since-28-october-checked-12-november-2026)). The agent verification that
operates at scale at the network edge today is run by commercial vendors who also sell the product that blocks the
traffic.


## Non-profit / neutral bodies (11)

| Name | What it is | What it does not do |
|---|---|---|
| [Agent2Agent (A2A) Project — Linux Foundation](https://www.linuxfoundation.org/press/linux-foundation-launches-the-agent2agent-protocol-project-to-enable-secure-intelligent-communication-between-ai-agents) | Google Cloud donated the Agent2Agent protocol, SDK and tooling to the Linux Foundation in June 2025, forming the community-driven Agent2Agent Project. Founding participants include AWS, Cisco, Microsoft, Salesforce, SAP and ServiceNow, with support claimed from over 100 technology companies. Lets ag | A2A is transport and discovery, not a trust root. It provides no revocation, no cross-organization credential verification authority, and operates no registry of who is legitimate. An A2A Agent Card is self-asserted metadata; A2A does not tell you whether to believe it. The project governs a protoco |
| [Agentic AI Foundation (AAIF) — Linux Foundation directed fund](https://www.linuxfoundation.org/press/linux-foundation-announces-the-formation-of-the-agentic-ai-foundation) | A directed fund under the Linux Foundation, announced 9 December 2025, co-founded by Anthropic, Block and OpenAI with support from Google, Microsoft, AWS, Cloudflare and Bloomberg. Founding projects: Model Context Protocol (Anthropic), goose (Block), AGENTS.md (OpenAI). The AAIF Governing Board hand | It governs CODE and protocol specifications — it is not an identity body. AAIF operates no agent registry, issues no credentials, verifies no agents, and revokes nothing. None of its three founding projects is an identity project. Being a neutral home for a protocol is categorically different from o |
| [Cloud Security Alliance — Agent Registry Specification v1](https://labs.cloudsecurityalliance.org/agentic/agentic-agent-registry-specification-v1/) | A CSA white paper dated 27 March 2026, status: draft. Defines a framework for authoritative records of AI agents: 'a structured representation of everything an organization knows about a specific deployed agent: its identity, capabilities, authorizations, ownership, provenance, and behavioral charac | CSA does NOT operate a registry. This is a paper specification telling organizations how they should build their own. Its cross-org model depends on explicit federation agreements between organizations — i.e. pre-existing bilateral arrangements, exactly what draft-reece-wimse says does not generaliz |
| [Decentralized Identity Foundation — Trusted AI Agents Working Group (KYA-OS, formerly MCP-I)](https://identity.foundation/working-groups/trusted-agents.html) | A Working Group at DIF, a registered 501(c)(6) non-profit membership organization. Chairs: Nicola Gallo (Nitro Agility), Andor Kesselman (Agent Overlay), Dmitri Zagidulin (Digital Credentials Consortium). Charter: 'defining an opinionated, interoperable stack to enable trustworthy, privacy-preservin | DIF operates the Universal Resolver (DID resolution) and a Decentralized Web Node community node, but neither is a root of trust or a revocation authority for agents — resolution is not vouching. The WG page does not state whether revocation or cross-organization revocation is covered, and I found n |
| [Linux Foundation — Agent Name Service (ANS)](https://www.linuxfoundation.org/press/linux-foundation-announces-intent-to-launch-agent-name-service-to-establish-trusted-identity-infrastructure-for-ai-agents) | On 23 June 2026 the Linux Foundation announced its INTENT TO LAUNCH the Agent Name Service — the wording is 'intent to launch', not a launch. ANS extends existing DNS infrastructure to provide trusted identity, verification and discovery for AI agents, described as a federated identity layer at inte | IT IS NOT OPERATING. As of this sweep (5 August 2026) it remains an announced intent — I found no evidence of a launched, live, production registry or root operated by the Linux Foundation. The press release does not explicitly address revocation mechanisms and gives no specifics on cross-organizati… **Update, 12 November 2026:** ANS launched as a Linux Foundation project on 10 November 2026, but the project runs no registry, log or status service, and the production ones its software points to are GoDaddy's (see [Changes since 28 October](#changes-since-28-october-checked-12-november-2026)). |
| [Linux Foundation — Agent2Agent (A2A) Protocol](https://developers.googleblog.com/en/google-cloud-donates-a2a-to-linux-foundation/) | Google announced the donation of A2A to the Linux Foundation on 23 June 2025 at Open Source Summit North America, establishing vendor-neutral governance. At its one-year mark (April 2026) the Linux Foundation reported 150+ supporting organizations, spec v1.0, integration across Google, Microsoft and | A2A is a communication and discovery protocol. Agent Cards advertise capability, not verified identity. It does not verify that an agent is who it claims to be against any authority, does not maintain a registry of legitimate operators, and defines no revocation. The Linux Foundation hosts the SPEC; |
| [Linux Foundation — DNS-AID](https://www.linuxfoundation.org/press/linux-foundation-announces-dns-aid-project-to-advance-decentralized-ai-agent-discovery) | Announced 27 May 2026 by the Linux Foundation. Originally developed by Infoblox. Initial supporting members: Cloudflare, CSC, Equinix, GoDaddy, IDC, Indeed, Internet Systems Consortium, WWT. A vendor-neutral framework for publishing, discovering and verifying AI agents and MCP servers using existing | Revocation is not explicitly addressed. Cross-organizational verification is implied by the open-standards approach but not detailed. Critically, by design it operates NO central registry and NO root of trust — verification bottoms out in whoever controls the DNS name, which means it inherits DNS's  |
| [MCP Authorization specification (Model Context Protocol)](https://modelcontextprotocol.io/specification/draft/basic/authorization) | The authorization section of the Model Context Protocol specification. Authorization is OPTIONAL in MCP. Built on OAuth 2.1 (draft-ietf-oauth-v2-1-13) plus RFC 6750, 8414, 7591, 8707, 9728, 9207, OAuth Client ID Metadata Documents, and OIDC Discovery/Registration. The MCP server acts as an OAuth 2.1 | It is explicitly transport-level client-to-server authorization, NOT agent identity. It defines no agent identifier, no agent credential, no registry, and no revocation beyond ordinary OAuth token lifetime and the issuing authorization server's own controls. It says the implementation details of the |
| [OWASP Agent Name Service (ANS)](https://genai.owasp.org/resource/agent-name-service-ans-for-secure-al-agent-discovery-v1-0/) | v1.0 whitepaper published 2025-05-14 under the OWASP GenAI Security Project's Agentic Security Initiative. DNS-inspired directory using PKI for identity, JSON Schema for structured communication, a structured ANSName encoding protocol/capability/provider/version, and a protocol adapter layer for A2A | It is a specification and reference code, not an operating registry with real registrants. The v1.0 resource does not detail CA infrastructure or CRL mechanics. No neutral operator was named. Name collides with the later, separate Linux Foundation ANS. **Corrected 12 November 2026:** the Linux Foundation ANS is not separate; it builds on this paper (see [Changes since 28 October](#changes-since-28-october-checked-12-november-2026)). |
| [OWASP GenAI Security Project — Agent Name Service (ANS) v1.0 whitepaper / draft-narajala-ans](https://genai.owasp.org/resource/agent-name-service-ans-for-secure-al-agent-discovery-v1-0/) | Published by the OWASP GenAI Security Project's Agentic Security Initiative on 14 May 2025 — labelled a whitepaper/guide, not a formal specification. A DNS-inspired framework using PKI identity verification, digital signatures and structured JSON schemas, with an ANSName encoding protocol, capabilit | It names NO actual operator. The draft discusses centralized, distributed, blockchain-based and federated models without choosing, requests no IANA action, and defers the decisive question: 'Establishing clear and comprehensive policies for name allocation, dispute resolution, operational practices  |
| [Project NANDA (MIT) — NANDA Index, AgentFacts, NANDA Passport](https://github.com/projnanda) | Research project created at MIT (nanda.media.mit.edu), governance US-based. Four-layer architecture: discovery, identity, federation, interoperability. A lean global Index maps an agent handle to cryptographically verifiable AgentFacts (JSON-LD, signed as W3C VCs v2, short-lived, with VC-StatusList  | Research infrastructure, not production: individual repos have single- to double-digit star counts, and the passport service secondary sources point at is a render.com endpoint. MIT is neutral as a university but this is one lab, not a governed non-profit registry with a membership or an appeals pro |

## Consortia (2)

| Name | What it is | What it does not do |
|---|---|---|
| [Agentic Resource Discovery (ARD) — Google / Linux Foundation AI Catalog WG](https://developers.googleblog.com/announcing-the-agentic-resource-discovery-specification/) | Open specification announced 2026-06-17, Apache 2.0, built on the AI Catalog data model with support from the Linux Foundation's AI Catalog Working Group. Covers publishing, discovering and verifying AI capabilities across the web; registries can verify a publisher's cryptographic identity, with the | The announcement does not mention revocation. It verifies *publishers* (domain-anchored), not individual agent instances or their behaviour. Governance is shared but Google authored it and ships the flagship product; 'launch partners' are shown as a logo wall without being named in text. |
| [Google — AP2 (Agent Payments Protocol)](https://cloud.google.com/blog/products/ai-machine-learning/announcing-agents-to-payments-ap2-protocol) | Announced 16 September 2025 with 60+ launch partners (Mastercard, PayPal, American Express, Coinbase, Adyen, Worldpay, Etsy, Salesforce, ServiceNow, Intuit, Okta, 1Password, Ethereum Foundation, MetaMask and others). Payment-agnostic: cards, stablecoins, real-time bank transfers. Core primitive is t | AP2 authorizes TRANSACTIONS, it does not identify AGENTS. The verifiable credentials are Checkout Mandates and Payment Mandates — authorization structures, not agent identity documents. AP2 defines no agent registry, no agent lifecycle management and no revocation of an agent. Google's own announcem |

## Standards bodies and specifications (22)

| Name | What it is | What it does not do |
|---|---|---|
| [draft-meunier-webbotauth-registry (Signature Agent Card)](https://datatracker.ietf.org/doc/draft-meunier-webbotauth-registry/) | Individual Internet-Draft, version -03 dated 26 June 2026, authors Maxime Guerreiro, Ulas Kirazci, Thibault Meunier (Cloudflare). Defines a 'Signature Agent Card' — a JSON metadata document a signature agent publishes describing 'its identity, purpose, rate expectations, and cryptographic keys'. Ext | Individual draft, NOT working-group adopted — it has no formal standing in the IETF standards process. It does not define key revocation. It does not specify who operates registries or under what governance, leaving authority and responsibility undefined. So it standardises the format of the list bu |
| [ERC-8004: Trustless Agents](https://eips.ethereum.org/EIPS/eip-8004) | Ethereum ERC (status: Draft) defining three singleton on-chain registries — Identity (ERC-721 + URIStorage, token resolves to an off-chain agent card), Reputation (signed feedback), Validation (independent validators score 0-100). Authors: Marco De Rossi, Davide Crapis, Jordan Ellis, Erik Reppel. Fo | Covers only agents someone chose to register on-chain — it is opt-in, not a census. Registration is self-service and permissionless, so an entry is a claim, not an accreditation. Revocation exists for *feedback* (revokeFeedback()) and validators can update scores, but there is no cross-vendor mechan |
| [FIDO Alliance — Agentic Authentication Technical Working Group](https://fidoalliance.org/fido-alliance-to-develop-standards-for-trusted-ai-agent-interactions/) | New FIDO TWG chaired by CVS Health, Google and OpenAI, vice-chaired by Amazon, Google and Okta. Companion expansion of the existing Payments TWG (chairs Mastercard, Visa) taking initial contributions of Google's Agent Payments Protocol and Mastercard's Verifiable Intent framework. Focus: verifiable  | The announcement centres on user→agent delegation, not on verifying an arbitrary third-party agent, and does not describe cross-organizational revocation. Member-driven and chaired by the largest incumbents (Google, OpenAI, Amazon, Okta, Visa, Mastercard) — neutral in form, incumbent-weighted in pra |
| [FIDO Alliance — Agentic Authentication TWG + Payments TWG](https://fidoalliance.org/fido-alliance-to-develop-standards-for-trusted-ai-agent-interactions/) | On 28 April 2026 FIDO announced initiatives to develop interoperable standards for agentic interactions and commerce. Two groups: a newly formed Agentic Authentication Technical Working Group (chairs from CVS Health, Google and OpenAI; vice-chairs from Amazon, Google and Okta) focused on secure dele | Covers agents it did not issue — in principle yes, that is the point of a standard, but nothing is shipped: no deliverable dates were announced. Revocable across vendors — NO; revocation is not named as a deliverable in the announcement. Neutral/non-profit — YES on governance, but FIDO publishes spe |
| [IETF agentproto (Agent Communication Protocols) — Working Group](https://datatracker.ietf.org/group/agentproto/) | A WG-forming BoF at IETF 126 in Vienna on 23 July 2026. The charter was approved and the group became active on 8 October 2026. Chairs: Leslie Daigle and Orie Steele. Area: Applications and Real-Time (ART). Scope: an agent dialog-management protocol, a reference architecture and use cases. Milestones run from use cases (December 2026) to the protocol going to the IESG (March 2028). | Identity is reused from OAuth, Web Bot Auth and WIMSE rather than defined here. The charter says verifiable agent identity, distinct from user identity, "enables independent revocation of agent access", but the group defines no revocation mechanism and operates nothing. At the BoF the room voted 154 to 51 to form a WG, but only 38 to 124 that the initial scope was correct. The scope was narrowed before chartering. |
| [IETF draft-hartman-credential-broker-4-agents (CB4A)](https://datatracker.ietf.org/doc/html/draft-hartman-credential-broker-4-agents-00) | Internet-Draft by Kenneth G. Hartman (SANS Institute), published 2026-03-29, expires 2026-09-30, no IETF endorsement. Defines a credential broker so 'agents never hold real long-lived credentials. Instead, they receive short-lived, narrowly scoped, auditable proxy credentials.' Three models: proxy g | Explicitly a credential *mediation* architecture, not an identity issuance system, and not a verification system. It secures agents you operate; it says nothing about verifying an agent someone else built or revoking one across organizations. |
| [IETF draft-sharif-x509-agent-identity-profile (X.509 Certificate Profile for Autonomous AI Agent Identity)](https://datatracker.ietf.org/doc/html/draft-sharif-x509-agent-identity-profile-02) | Internet-Draft by Raza Sharif (CyberSecAI Ltd), version 02 dated 2026-07-26 (v03 also exists), intended Standards Track. Defines an X.509v3 profile with agent-specific metadata. Explicitly CA-agnostic: 'Any certificate authority can issue agent identity certificates conforming to this profile.' Revo | It is an individual Internet-Draft with no IETF endorsement, no working group adoption I could confirm, and no deployment. It specifies the *format* of a revocation check, not who operates a revocation authority or which CAs are trusted — so cross-vendor revocation still depends on a trust-anchor pr |
| [IETF draft-tonyai-a2a-trust (Agent-to-Agent Trust, Identity, and Verifiable Provenance)](https://datatracker.ietf.org/doc/html/draft-tonyai-a2a-trust-00) | Internet-Draft v00 by Tony Trujillo (individual submission), May 2026, expires 2026-11-21. Agent templates as CA-signed identity artifacts; verifiable spawn chains tracing provenance to registered templates; X.509 chains where a parent may only spawn children listed in its CanSpawn field and a child | Directly answers the neutrality question in the negative: 'Cross-organizational agent spawning MUST be explicitly authorized by the resource-owning organization. No implicit trust exists between organizations.' Verification requires a pre-established trust anchor (federated CA, explicit CA trust, or |
| [IETF OAuth WG — agent-related extensions (ID-JAG and individual drafts)](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/) | The chartered IETF OAuth WG has draft-ietf-oauth-identity-assertion-authz-grant (Identity Assertion JWT Authorization Grant, 'ID-JAG', v04) — a WG document profiling the JWT Authorization Grant to give a client delegated access to a resource in ANOTHER trust domain on behalf of a user without a dire | ID-JAG is optimized for the case where an identity assertion is available 'from an identity provider trusted by all OAuth authorization servers' — i.e. it presupposes a pre-existing shared trust relationship, exactly the assumption draft-reece says 'does not generalize to the open, many-to-many case |
| [IETF RFC 9421 — HTTP Message Signatures](https://datatracker.ietf.org/doc/rfc9421/) | Published RFC, Proposed Standard, February 2024, from the IETF httpbis Working Group. Authors: Annabelle Backman (Amazon), Justin Richer (Bespoke Engineering), Manu Sporny (Digital Bazaar). Defines how to cryptographically sign components of an HTTP message. | Deliberately scoped to the signature mechanism ONLY. It explicitly requires applications to define separately 'a means of retrieving the key material used to verify the signature' and 'a means of determining that a given key and algorithm used for a signature are appropriate for the context'. It def |
| [IETF Web Bot Auth Working Group (webbotauth)](https://datatracker.ietf.org/wg/webbotauth/about/) | A chartered IETF working group (charter-ietf-webbotauth-01, approved) in the Web and Internet Transport area, chaired by David Schinazi and Rifaat Shekh-Yusef, to 'standardize methods for cryptographically authenticating automated clients and providing additional information about their operators to | The charter deliverables are authentication techniques, a mechanism to convey bot information using existing identifiers, and operational best practices. Revocation lists and a bot registry are NOT charter deliverables — the charter mentions 'key management' and 'lifecycle management' as operational |
| [IETF WIMSE Working Group (Workload Identity in Multi System Environments)](https://datatracker.ietf.org/doc/charter-ietf-wimse/) | Chartered IETF Working Group (chartered 2024) addressing fine-grained least-privilege access control for workloads deployed across multiple service platforms, public and private clouds. Focused on REST/HTTP technologies. Producing documents including draft-ietf-wimse-workload-identity-practices (v05 | Chartered around workload identity in multi-system environments, not AI agents specifically, and not around a root of trust. It does not operate a registry, does not issue or revoke credentials, and has not delivered a cross-organization agent revocation mechanism. The cross-org piece exists only as |
| [ITU-T Focus Group on Trust and Identity for Humans and Agentic AI (FG-TIDA)](https://www.itu.int/en/ITU-T/focusgroups/tida/Pages/default.aspx) | ITU focus group announced 2026-07-09, reporting to ITU-T Study Group 17 (security). Objectives include common terminology and reference architectures for AI identity and discovery, lifecycle assurance models and trust frameworks, security criteria for continuous assessment of AI behaviour, and a sta | Produces nothing yet. First meeting Paris November 2026, second Geneva January 2027. Focus groups issue deliverables, not Recommendations — output feeds SG17 later. No registry, no revocation, no verification service; it is a study group. |
| [NIST AI Agent Standards Initiative](https://www.nist.gov/news-events/news/2026/02/announcing-ai-agent-standards-initiative-interoperable-and-secure) | Announced 2026-02-17 by NIST's Center for AI Standards and Innovation (CAISI) and Information Technology Laboratory, with NSF and interagency partners. Three prongs: industry-led standards development and international leadership, open-source protocol development, and research on AI agent security a | NIST is coordinating, not operating. It is explicitly 'industry-led' — no registry, no credential, no revocation authority, no verification service. US-scoped. |
| [NIST AI Agent Standards Initiative (CAISI)](https://www.nist.gov/news-events/news/2026/02/announcing-ai-agent-standards-initiative-interoperable-and-secure) | Announced 17 February 2026 by NIST's Center for AI Standards and Innovation (CAISI). Three pillars: (1) 'Facilitating industry-led development of agent standards and U.S. leadership in international standards bodies'; (2) 'Fostering community-led open source protocol development and maintenance for  | Explicitly convening and research, NOT operational infrastructure. The announcement gives no indication NIST will operate any registry or identity issuance for agents — it describes leveraging 'convenings, RFIs, listening sessions, and other approaches'. NIST issues no agent credentials, verifies no |
| [OpenID Foundation — AI Identity Management Community Group (AIIM CG)](https://openid.net/cg/artificial-intelligence-identity-management-community-group/) | An OpenID Foundation COMMUNITY GROUP (explicitly not a Working Group). Commissioned by the OIDF Board in April 2025. Co-chairs: Atul Tulshibagwale (CrowdStrike) and Jeff Lombardo (AWS). Meets biweekly with three subgroups (Taxonomy, Use-cases, Threat Modelling). Published the whitepaper 'Identity Ma | Protocol development is EXPLICITLY OUT OF SCOPE. The group's own charter states that 'Development of any global standards protocols related to AI Agents & Identity' will be deferred to formal working groups. It has produced NO normative standards. It issues nothing, verifies nothing, revokes nothing |
| [OpenID Foundation — AuthZEN Working Group (agent-era drafts: AARP, COAZ)](https://openid.net/openid-foundation-advances-authorization-for-the-agent-era-with-new-authzen-working-group-drafts/) | The OIDF AuthZEN Working Group (a real WG, unlike AIIM CG) announced two official Working Group Drafts on 15 June 2026: the AuthZEN Access Request and Approval Profile (AARP), covering prerequisite authorization when policy cannot yet authorize an action, and the AuthZEN Profile for Model Context Pr | Scoped to authorization DECISIONS only. It does not cover agent identity verification across organizations, does not cover credential revocation, and does not establish identity. It assumes you already know who the agent is and that some policy engine within your own trust domain has an opinion. It  |
| [W3C Agent Identity Registry Protocol Community Group](https://www.w3.org/community/agent-identity/) | W3C Community Group, proposed 22 April 2026, call for participation 24 April 2026. Chair listed as Adolfo Grego (proposer recorded as Aaron Adolfo Grego). 41 participants listed. Stated scope: a DID method for agent identity resolution; an agent credential format based on W3C VCs; a trust negotiatio | Nothing yet, in practice. W3C Community Groups produce no W3C Standards and the group's own page carries W3C's disclaimer that 'W3C's hosting of this group does not imply endorsement of the activities'. Approximately three months old at time of sweep; I found NO published specification, draft, or re |
| [W3C AI Agent Protocol Community Group](https://www.w3.org/community/agentprotocol/) | W3C Community Group launched 8 May 2025, co-chaired by Gaowei Chang and Song XU. Scope covers inter-agent communication and discovery, an agent identity framework based on open standards, standardized capability metadata, security/privacy mechanisms including authentication and encryption, and inter | Community Group output is not a W3C Standard. Its centre of gravity is communication/discovery, not a trust root. It does not operate a registry, does not verify agents issued by third parties against a shared anchor, and I found no revocation mechanism or cross-organization revocation propagation i |
| [W3C Bitstring Status List v1.0](https://www.w3.org/TR/vc-bitstring-status-list/) | W3C Recommendation, 15 May 2025. Privacy-preserving, space-efficient mechanism for publishing suspension/revocation status of Verifiable Credentials as compressed bitstrings (~131,072 entries per list). | CRITICAL LIMIT: revocation is issuer-only. The spec does not permit revocation by any party other than the issuer or its designated delegate — so it cannot express 'organization B revokes an agent organization A issued'. It requires the issuer to publish and keep the status list online and reachable |
| [W3C Decentralized Identifiers (DIDs) v1.1](https://www.w3.org/TR/did-1.1/) | W3C Candidate Recommendation, published 5 March 2026 (NOT yet a full Recommendation). Architecture and data model for decentralized identifiers. | Explicitly leaves trust establishment out of scope. Revocation is delegated to individual DID method specifications, not defined in core. Resolution is out of scope (deferred to DID Resolution v0.3). It confers no trust: a DID proves control of a key, not that anyone vouches for the agent. No regist |
| [W3C Verifiable Credentials Data Model 2.0](https://www.w3.org/TR/vc-data-model-2.0/) | W3C Recommendation, published 15 May 2025, by the W3C Verifiable Credentials Working Group. Defines the data model for verifiable credentials. | It is a FORMAT, not a trust layer. It does not define revocation itself — it defers to a separate credentialStatus spec (e.g. BitstringStatusListEntry). It says nothing about who may issue agent credentials, does not cover agents it did not issue (the concept does not apply — there is no issuer), is |

## Single-vendor products (88)

| Name | What it is | What it does not do |
|---|---|---|
| [Agent Passport (agentpassportai.com / Agent Holdings LLC)](https://agentpassportai.com/) | 'An open-source consent layer for AI agents' — cryptographically signed, time-limited, scoped mandates before agents execute actions, across six operation classes (Financial, Communications, Filesystem, Execution, Data, External API). Framework-agnostic middleware for OpenAI, LangChain, CrewAI. MIT- | Gates actions for agents *you* register locally; it does not verify third-party agents (the closest feature is scanning skills for malicious code before install). No cross-organizational revocation. Repo metrics are small (3 stars, 21 commits on the linked GitHub org) versus the claimed install coun |
| [Agent Passport (zerobase-labs, Show HN)](https://news.ycombinator.com/item?id=47096131) | Show HN by user samerismail: Ed25519 challenge-response authentication with private keys never leaving the agent, JWT identity tokens with 60-minute TTL and revocation, a 0-100 risk-scoring engine driving allow/throttle/block, one-line verification integration. MIT licensed, demo at agent-passport.v | Revocation is of its own JWTs within its own deployment, not cross-organizational. It verifies agents that enrolled with it. The HN thread is a naming dispute: a commenter claiming to be an Agent Holdings co-founder alleged trademark infringement, and further commenters claimed their own independent |
| [Agent Passport System (APS) — aeoess / Tymofii Pidlisnyi](https://github.com/aeoess/agent-passport-system) | Apache-2.0 protocol by Tymofii Pidlisnyi (AEOESS) with co-maintainer Nikita Letov. Three primitives: Ed25519-anchored passport identity with attestation grades; delegation chains where authority can only narrow monotonically; signed accountability receipts. 36 stars, 11 forks, ~1,050 commits, 4,361  | It was formally proposed to the Agentic AI Foundation (Linux Foundation) as project-proposals issue #14 and was DECLINED — so it has no neutral steward and remains an individual project. 36 stars means effectively no adoption. Revocation cascades within a delegation chain rooted at an issuer; there  |
| [Agentic Commerce Protocol (ACP) — OpenAI + Stripe](https://github.com/agentic-commerce-protocol/agentic-commerce-protocol) | An interaction model and open standard connecting buyers, their AI agents, and businesses to complete purchases. The specification is maintained by OpenAI and Stripe; announced 7 October 2025 alongside Instant Checkout in ChatGPT (US Etsy sellers, then Shopify merchants). Currently in beta. Uses Str | Governed by two commercial vendors, not a foundation or standards body — 'open standard' here means published, not neutrally governed. It is a checkout protocol: it does not define agent identity, does not verify agents that neither OpenAI nor Stripe issued, maintains no agent registry and has no re |
| [Agentic Fabriq](https://www.ycombinator.com/companies/agentic-fabriq) | YC Winter 2026. YC one-liner: "The control plane for AI agents." Their words: "Agentic Fabriq helps companies securely manage what AI agents can access and do across business tools, data, and teams. We give each agent an identity, scoped permissions, approval flows, and audit logs, so employees and  | Issues identity ONLY to agents inside the deploying customer's own organization. Their site frames everything as "Internal Agents" and "Customer-Facing Agents" that the company itself operates. No mention of verifying or registering agents from external organizations, no registry or root-of-trust cl |
| [Agentic Fabriq (YC W26)](https://www.ycombinator.com/companies/agentic-fabriq) | YC Winter 2026, founded 2025, team of 2 in San Francisco. Founders Paulina Xu and Matthew Xu (both MIT dropouts). YC one-liner: 'The control plane for AI agents.' Gives each agent an identity, scoped permissions, approval flows and audit logs across business tools; secure credential vault and token  | Covers agents the customer controls; it does not verify third-party agents. 'One-click revocation' means revoking access the customer granted, inside the customer's boundary — not cross-organizational. No funding amount disclosed on the YC page. Two-person single vendor. The 500+ figure is self-repo |
| [AgentKeys (agentkeys.io)](https://agentkeys.io/) | A live, priced SaaS credential proxy for AI agents. Headline: "Your AI agents shouldn't see your secrets." Each agent gets a unique proxy token (`pxr_…`); real API keys, OAuth tokens, passwords or cookies are encrypted with AES-256-GCM ("Plaintext never stored", "Per-workspace master keys") and inje | Cannot verify or revoke any agent it did not itself issue. Revocation is explicitly internal — "Revoke a token at any time by removing the agent-credential assignment in the dashboard" — i.e. it kills a proxy token AgentKeys minted, nothing more. Explicitly workspace-isolated: "Each workspace has it |
| [AgentPhone](https://www.ycombinator.com/companies/agentphone) | YC Spring 2026. YC one-liner: "Phone Numbers for AI Agents." Their words, which make the identity claim explicit: "The $2T global telecom industry was built for humans. Agents can't act in the real world today because without a phone number, they lack identity. AgentPhone gives every AI agent its ow | A phone number is an address, not a credential — it carries no issuer, no capability scope, no revocation semantics beyond releasing the number. Does not cover agents it did not provision, is not revocable across vendors, is not neutral. No registry, attestation, or verification claim found. |
| [Aglide](https://www.ycombinator.com/companies/aglide) | YC Summer 2023. YC one-liner: "Connect every disconnected app to your SSO." Their words: "Aglide SSO lets security and IT teams connect non-standard and legacy apps... directly to their existing identity provider (Okta, Entra, OneLogin, Ping, etc.), with no need for app-side integration... Our agent | IMPORTANT DISAMBIGUATION: this is agents used AS the mechanism for HUMAN SSO, not identity for agents. It does not issue, verify, or revoke agent identity at all. Included here only so it is not miscounted as an agent-identity player. |
| [agnt8x (EightX Labs Ltd)](https://agnt8x.ai/identity) | AI-compute infrastructure platform combining routing, identity, payments and marketplace. Its 'Agent Passport' is a cryptographic identity object per agent, currently HMAC-SHA256 signed with a stated upgrade path to Ed25519 via HSM; payment authority, spend limits, compliance profile, reputation and | Only covers agents registered on agnt8x — a platform passport, not an internet passport. HMAC-SHA256 is a shared-secret MAC, meaning verification requires the secret, i.e. a third party cannot independently verify a passport; Ed25519 is future work. W3C DID export is mentioned only as future interop |
| [AGNTCY (Linux Foundation project) — Agent Identity / Agent Badge](https://docs.agntcy.org/identity/identity/) | AGNTCY is a Linux Foundation project (Cisco-originated) to standardize open multi-agent system infrastructure. Its Agent Identity component provides cryptographically verifiable identity and access control so agents can act across organizational boundaries, and lets you onboard, create and verify id | NO REVOCATION. Its own tracker issue agntcy/identity-service#105 (opened 7 November 2025) states plainly: 'There is currently no revocation or credential status mechanism.' Revocation via Bitstring Status List 2.0 is planned, not shipped — and even when shipped, Bitstring Status List is issuer-only, |
| [Akamai, DataDome, HUMAN Security, F5, Vercel — Web Bot Auth verifier side](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/browser-web-bot-auth.html) | The other edge/bot-management vendors implementing Web Bot Auth verification. AWS's AgentCore documentation names Cloudflare, HUMAN Security, Akamai, DataDome and F5 as the bot control vendors it currently supports for signed traffic. Akamai announced a partnership with Visa to support the Trusted A | Each vendor keeps its OWN allowlist and its own inclusion/removal policy. Vercel's Verified Bot Directory and Cloudflare's BotBase are separate namespaces with no shared revocation. AWS's own docs warn 'WAF provider support and policies vary. Not all websites will recognize or allow signed agent tra |
| [Allowance](https://www.ycombinator.com/companies/allowance) | YC Spring 2026. YC one-liner: "The spend control layer for AI agents." Their words: "Allowance lets AI agents make purchases on a user's behalf without ever exposing your real card number. Users approve purchases directly from their iPhone with customizable controls like spending limits, merchant re | The credential is a scoped payment token, not an identity. It attests nothing about who or what the agent is, covers only transactions routed through Allowance, and has no cross-vendor revocation or registry. |
| [Alter](https://www.ycombinator.com/companies/alter) | YC Summer 2025. YC one-liner: "Secure access control and authorization platform for agent workflows." Their words: "Alter is a zero-trust identity and access control platform purpose-built for AI agents. It wraps every tool call in strong authentication, fine-grained authorization, and real-time gua | Does NOT cover agents it did not issue credentials for. Their YC launch post makes no claim to be a registry, neutral standard, or root of trust, and no mention of verifying agents issued by other organizations — it is a control layer an org deploys over its own agents. Revocation is intra-tenant to |
| [Alter (product name "Alter Vault"; alterauth.com)](https://www.ycombinator.com/companies/alter) | A YC Summer 2025 company, founded 2025, based in New York City, team size 2. Founders Srikar Dandamuraju (Co-Founder & CEO, former Platform Lead at Goldman Sachs) and Kevan Dodhia (Co-Founder & CTO, previously Compute.ai). YC's verbatim one-liner: "Secure access control and authorization platform fo | Alter issues the agent identity itself and only resolves identities it issued. Its own identity docs describe exactly two runtime identities — app identity (scoped by API key) and agent identity (a named agent inside your app) — issued either as managed-agent per-agent keys (`alter_key_…`) or minted |
| [Alter (YC S25)](https://www.ycombinator.com/companies/alter) | YC Summer 2025, founded 2025 by Srikar Dandamuraju (CEO) and Kevan Dodhia (CTO), backgrounds at Goldman Sachs and Compute.ai. Zero-trust identity and access control for AI agents: wraps every tool call in strong authentication, parameter-level request verification, fine-grained RBAC/ABAC authorizati | Purely inbound-to-your-own-agents: it does not verify agents issued by anyone else, has no registry, and no cross-organizational revocation. Revocation means killing your own ephemeral tokens. Single vendor. Note the alter.ai domain is not theirs — the company points to alterauth.com; earlier writeu |
| [American Express — Agentic Commerce Experiences (ACE)](https://www.americanexpress.com/en-us/company/agentic-commerce/) | ACE developer kit, with Account Enablement, Intent Intelligence and Payment Credentials specifications available as of 14 April 2026. Agent Registration and Cart Context specifications are still under development. Amex states that agents must be 'registered with American Express and integrated with  | Notably, the Agent Registration spec — the actual identity piece — is the one still unshipped as of April 2026. Verification is explicitly bounded to 'the American Express network'. No coverage of agents Amex did not register, no cross-vendor revocation, and closed-loop by design rather than interop |
| [Anthropic — MCP authorization specification](https://modelcontextprotocol.io/specification/draft/basic/authorization) | The Model Context Protocol authorization spec, transport-level, OPTIONAL, built on OAuth 2.1 plus RFC 9728 Protected Resource Metadata (MUST), RFC 8707 Resource Indicators (MUST), RFC 9207 issuer identification, OAuth Client ID Metadata Documents (SHOULD; Dynamic Client Registration RFC 7591 now dep | This is authorization, not agent identity. It identifies an OAuth CLIENT, not an agent, its operator, or its principal. It defines no registry, no agent directory, no cross-vendor verification and no revocation beyond ordinary OAuth token expiry/refresh. Separately: no primary Anthropic documentatio |
| [AstraSync AI — Know Your Agent (KYA)](https://astrasync.ai/) | 'Register once, verify everywhere with blockchain-backed credentials'. Agent registration with cryptographic proofs, blockchain-recorded identities, a trust score that updates with verified interactions, a global registry, and an instant verification API. Also offers 'Know Your Developer' (KYD) card | Cross-organizational revocation is not addressed anywhere I could find on the site. It only covers agents that registered with AstraSync, so a verifier querying it learns 'not in our registry', which is not the same as 'not legitimate'. No funding, team, or corporate details published; footer still  |
| [AWS — Bedrock AgentCore Identity + AgentCore Browser Web Bot Auth](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/browser-web-bot-auth.html) | Two distinct things. (1) AgentCore Identity: identity and credential management for agents — 'workload identities' as a stable anchor across IAM roles, OAuth2 tokens and API keys, plus an 'agent identity directory' that is 'the authoritative registry for managing and organizing agent identities'. Cr | The 'authoritative registry' is authoritative for exactly one AWS account — it is a tenant directory, not an internet registry. The Web Bot Auth identity asserted on the wire is AgentCore's, not the customer's individual agent: AWS registers with the bot vendors and holds the keys, so a site sees 'A |
| [AWS Agent Registry (Bedrock AgentCore)](https://aws.amazon.com/about-aws/whats-new/2026/04/aws-agent-registry-in-agentcore-preview/) | Announced in Preview April 2026 via Amazon Bedrock AgentCore: a private, governed catalog and discovery layer for agents, tools, skills, MCP servers and custom resources within an organization. | Explicitly *private* and org-scoped — the inverse of a public verification layer. Covers agents inside your AWS account, not agents anyone else issued. No public verification, no cross-org revocation. Preview status. Single vendor. |
| [Capacitive](https://www.ycombinator.com/companies/capacitive) | YC Spring 2025. YC one-liner: "The data gateway for agents." Their words: "We supercharge agents from Cursor to AgentKit with product and team-level context. Connect us once to where your internal data lives, then create secure data gateways with granular cross-platform permissions, comprehensive mo | Permissions the data side, not the agent's identity. Does not issue, verify, or revoke agent identity; no registry, no standards, no cross-org trust. |
| [Chimoney APort (AI & Human Digital Identity)](https://chimoney.io/products/ai-human-digital-identity/) | Issues W3C DID-compliant digital passports for both AI agents and humans, auto-generating DIDs with built-in KYC/KYB at stated Level 4 assurance, positioned for regulated financial environments and aligned to eIDAS and NIST. | Issuance only — the page describes creating passports, not verifying passports issued by others. No revocation information on the page. No YC affiliation, funding, or open-source status stated on this page (I did not confirm any of those). Single vendor; Chimoney's core business is payments, so the  |
| [Clawvisor](https://www.ycombinator.com/companies/clawvisor) | YC Spring 2026. YC one-liner: "The Authorization Layer for AI Agents." Their words: "Clawvisor lets AI agents use apps like Gmail, Slack, and Google Drive without going rogue or ever seeing your credentials. You approve tasks once. Clawvisor enforces them on every request." Own site: "Your agents fl | A gateway/proxy, explicitly not a registry or root of trust. No third-party agent verification — it scopes access for agents inside one org's own deployment. No standards, no DIDs, no verifiable credentials, no cross-organizational revocation. Security model is task-based and intra-organizational, c |
| [Cloudflare — Web Bot Auth / signed agents / Verified Bots / BotBase](https://blog.cloudflare.com/signed-agents/) | Cryptographic bot and agent authentication at the CDN edge using HTTP Message Signatures (RFC 9421). Timeline from Cloudflare's own posts: 1 July 2025 message signatures added to the Verified Bots Program; 28 Aug 2025 'signed agents' introduced as a new classification for agents 'generally directed  | Verifies agents it did not issue — YES, that is the point, and the registry format is explicitly open ('Anyone can maintain and host these lists'). BUT: (1) Web Bot Auth identifies the OPERATOR, not the individual agent instance or the human principal behind it. (2) 'Verified'/'signed' status is gra |
| [Cloudflare Web Bot Auth / Signed Agents](https://blog.cloudflare.com/signed-agents/) | IETF-draft standard led by Cloudflare using HTTP Message Signatures (RFC 9421). An agent operator publishes a public key at /.well-known/http-message-signatures-directory on the domain named in the Signature-Agent header; the verifier fetches that key, verifies the signature and checks the timestamp | Proves *which operator signed the request*, not that the operator is trustworthy, nor what the agent is permitted to do. The curated directory and allowlist admission (apply in the Cloudflare dashboard) is a single-vendor gate on top of the neutral crypto. No cross-organizational revocation authorit |
| [Cloudflare Web Bot Auth / Verified Bots (the only thing operating at scale today)](https://developers.cloudflare.com/bots/reference/bot-verification/web-bot-auth/) | Cloudflare's production implementation of Web Bot Auth, live today, with a test endpoint at crawltest.com/cdn-cgi/web-bot-auth. Bot operators register via the Cloudflare dashboard (Manage Account > Configurations > Bot Submission Form), select 'Request Signature' as the verification method, and supp | It is single-vendor and commercial. Cloudflare verifies only bots registered with Cloudflare — the documentation focuses exclusively on Cloudflare's own verification system with no mention of recognizing agents verified by other parties or interoperating with external registries. It does NOT verify  |
| [Concordium — Agent Identity Provider / on-chain Agent Registry](https://www.concordium.com/article/verified-humans-verified-agents-one-protocol) | Article dated 2026-04-07. Protocol-level identity for agents: an on-chain Agent Registry with verified-badge support, plus an Agent IDP issuing ZKP-verifiable credentials so agents can prove spending limits, jurisdictional permissions and authorisation without exposing underlying data. Claim: 'No ot | This is Concordium's own promotional content with no external verification. It does not state whether it verifies agents issued by other organizations, and says nothing about revocation. Chain-scoped and single-vendor — trust is inherited from one L1's identity provider set. |
| [ContextFort](https://www.ycombinator.com/companies/contextfort) | YC Summer 2025. YC one-liner: "Visibility and Controls for Browser Agents." Their words: "ContextFort gives security teams visibility and controls for AI browser agents. It's a Chrome extension that: Detects when an AI agent takes control of the browser; Records every action during the session (page | Detection, not identity — it infers agent-vs-human on the endpoint it controls. It does not verify a claimed agent identity issued by anyone, has no registry, no credential, no revocation. Deployed on the org's own managed browsers, so nothing about agents from outside. |
| [Cubitrek Agent Passport](https://cubitrek.com/blog/agent-passport) | An open specification: one signed JSON document at /.well-known/agent-passport.json on the issuer's own domain, Ed25519 signature, DNS-anchored. Seven required fields (version, issuer, agent, authority, issuedAt, expiresAt, signature). MIT-licensed reference verifier published on npm as @cubitrek/ag | Revocation is per-issuer and self-hosted — the issuer publishes its own list, so an issuer that refuses to revoke simply doesn't. There is no cross-organizational revocation and no authority above the issuer. Governance is a marketing agency's GitHub repo, not a neutral body; adoption unverified. On |
| [CyberArk (now Palo Alto Networks) — Secure AI Agents](https://www.cyberark.com/press/cyberark-introduces-first-identity-security-solution-purpose-built-to-protect-ai-agents-with-privilege-controls/) | CyberArk Secure AI Agents Solution reached general availability in November 2025, extending the CyberArk Identity Security Platform with privilege controls for AI agent identities: discovery/visibility of agents, securing their access to databases, zero standing privileges. Palo Alto Networks comple | Purely enterprise-perimeter. It secures agents operating within the customer's environment; there is no facility for verifying an agent another organization issued and sent to you, no cross-vendor revocation, and no registry anyone else consults. Now owned by a single large security vendor, so less  |
| [Decawork](https://www.ycombinator.com/companies/decawork) | YC Summer 2026. YC one-liner: "The Agent Control Plane for IT teams." Their words: "With Decawork, every agent ships one standard way: its own identity and scoped credentials, with IT's sign-off before it goes live... IT sees every agent, controls what it can touch, and audits every action, with app | Identity is issued by the customer's own IT to the customer's own internal agents. Does NOT verify agents from outside the organization, is not a registry, and revocation is retiring an agent inside one tenant. No DIDs, VCs, standards, or cross-org trust. |
| [Delinea (+ StrongDM)](https://delinea.com/news/delinea-strongdm-to-unite-redefine-identity-security-for-the-ai-era) | Announced a definitive agreement to acquire StrongDM on 15 January 2026, combining enterprise PAM with just-in-time runtime authorization. On 29 July 2026 released runtime authorization for AI agents, claiming to be the only platform enforcing policy on what agents do inside a session before they ac | Same perimeter limitation as CyberArk. Governs agents operating inside the customer's infrastructure; no verification of externally issued agents, no cross-organization revocation, no neutral registry. Gartner is a secondary source and its 'Agent Identity category' listing should not be read as a ca |
| [Descope Agentic Identity Hub](https://www.descope.com/press-release/agentic-identity-hub) | Standards-based agent connectivity: Inbound Apps let any application become its own OAuth identity provider so AI agents can authenticate, access authorized user data and take scoped actions on behalf of users with explicit consent. Also covers MCP servers; integrates with Amazon AgentCore Identity. | Verifies that an agent holds a valid OAuth grant from *your* users; it does not tell you anything about an agent that has no relationship with your IdP. No registry of agents at large, no cross-organizational revocation — revoking a grant revokes it in your tenant only. Single commercial vendor. |
| [DNSid (Innovation Labs by Identity Digital) + draft-ihsanullah-dnsid](https://datatracker.ietf.org/doc/draft-ihsanullah-dnsid/) | Launched 27 April 2026 by Innovation Labs, a division of Identity Digital Inc. (a for-profit domain registry operator). Assigns each agent an FQDN under a domain controlled by its accountable entity and publishes DNS TXT records pointing to the agent's cryptographic keys, lifecycle log and operation | Its neutrality claim ('Not owned or controlled by any single vendor or platform') rests on DNS being neutral infrastructure — but DNSid itself is run by Identity Digital, a for-profit domain registry operator with a commercial interest in DNS-anchored naming. It is NOT a non-profit and NOT consortiu |
| [draft-meunier-webbotauth-httpsig-protocol (Web Bot Auth protocol)](https://datatracker.ietf.org/doc/draft-meunier-webbotauth-httpsig-protocol/) | Active individual Internet-Draft, version 00, dated 26 June 2026 (expires 28 December 2026). Authors: Thibault Meunier (Cloudflare) and Sandor Major (Google). Successor to the expired draft-meunier-web-bot-auth-architecture (v05, 2 Mar 2026). Not endorsed by the IETF; no formal standing in the stand | Does NOT define revocation. Section 5.4 handles 'Key Compromise Response' only by telling operators to stop using compromised keys, generate new keypairs, and recommending origins support rapid key rotation and monitor for suspicious signatures — that is rotation, not revocation, and there is no aut |
| [draft-meunier-webbotauth-registry (Registry and Signature Agent Card)](https://datatracker.ietf.org/doc/draft-meunier-webbotauth-registry/) | Individual Internet-Draft, version 03, dated 26 June 2026. Authors: Maxime Guerreiro (Cloudflare), Ulas Kirazci (Amazon), Thibault Meunier (Cloudflare). Defines the 'Signature Agent Card' — a JSON metadata document describing a bot: identity, cryptographic keys, purpose, rate expectations, under a w | Does NOT define a revocation mechanism and does NOT name or designate a registry operator. It is deliberately operator-agnostic: registry endpoints can be on GitHub, a public file server, or dedicated infrastructure, and operators may gate access behind authentication. That means it specifies the sh |
| [Egoist Machines](https://www.ycombinator.com/companies/egoist-machines) | YC Summer 2026. YC one-liner: "User-owned memory and preferences that work across every AI app." Their words: "We're building AI Passport, a personal memory layer that works across AI apps... AI Passport replaces those scattered profiles with one card you own... Apps that want to use your context re | IMPORTANT: this is the only YC company in the sweep whose architecture matches the shape of an agent passport — a portable, user-held credential granting scoped access to parties that did not issue it, with revocation at any time and an audit receipt trail. But the subject is the HUMAN USER, not the |
| [ENSIP-25 — Verifiable AI Agent Identity with ENS](https://ens.domains/blog/post/ensip-25) | ENS Improvement Proposal published by ENS Labs Ltd (enslabs.eth), blog dated 2026-03-04, spec at docs.ens.domains/ensip/25. Defines the ENS text-record key format agent-registration[<registry>][<agentId>], using an ERC-7930 interoperable address for the registry (ERC-8004 IdentityRegistry given as t | Requires *bidirectional* attestation — the docs state one-sided claims from either the registry side or the ENS side alone 'cannot be verified'. Naming/binding only: no credentials, no capability assertions, no revocation semantics beyond clearing a text record. Crypto-native only; useless to a veri |
| [Executor](https://www.ycombinator.com/companies/executor) | YC Summer 2026. YC one-liner: "The open source integration management layer for AI." Their words: "Executor.sh is an MCP gateway that allows you to sign in once to all of your integrations and use them with any client. We enable you to connect your agents to anything (MCP, GraphQL, OpenAPI)... If yo | Pure gateway. No agent identity issuance, no verification of third-party agents, no registry, no revocation across organizations, no standards/credential work. Open source but single-vendor. |
| [Golf](https://www.ycombinator.com/companies/golf) | YC Spring 2025. YC one-liner: "Agentic AI Security and Governance." Their words: "Golf gives enterprises visibility into shadow AI and control over AI agents and MCP. See what's connected, enforce policies, and generate audit trails - all from one place." | Discovery and policy inside one enterprise's perimeter. Does not issue or verify agent credentials, is not a registry, no cross-org revocation, no standards work found. |
| [Google Cloud — Gemini Enterprise Agent Platform Agent Identity](https://docs.cloud.google.com/gemini-enterprise-agent-platform/govern/agent-identity-overview) | Announced at Google Cloud Next '26. Provides 'a strongly attested, cryptographic identity for each agent' based on the SPIFFE standard, with SPIFFE IDs of the form spiffe://TRUST_DOMAIN/resources/SERVICE/RESOURCE_PATH, letting agents authenticate to MCP servers, cloud resources, endpoints and other  | Documented scope is Agent Runtime and Gemini Enterprise — Google Cloud-hosted agents. No documentation found for third-party or external agents operating outside Google's ecosystem. The Agent Registry indexes the enterprise's OWN agents. Revocation exists via the auth manager for user-delegated perm |
| [Hyperbrowser](https://www.ycombinator.com/companies/hyperbrowser) | YC Summer 2021. YC one-liner: "Web infra for AI agents." Their words: "Hyperbrowser.ai is the internet infrastructure for AI agents. We provide instant, scalable browser infra with built-in CAPTCHA solving, proxy management, and anti-bot detection." | Included as the structural counter-example: the current YC-funded answer to "how does an agent get past a bot wall" is CAPTCHA solving and proxy rotation — i.e. evasion — rather than presenting a verifiable agent credential. No identity, no registry, no revocation. This is direct evidence that the c |
| [Identity Digital — DNSid](https://www.globenewswire.com/news-release/2026/04/27/3281553/0/en/identity-digital-launches-neutral-dns-anchored-identity-standard-for-ai-agents.html) | Launched 2026-04-27 by Innovation Labs, a new division of Identity Digital (operator of the world's largest TLD portfolio, 28M+ domains, plus the name.com registrar). DNSid is a durable identifier binding an agent to verifiable ownership using DNS, PKI and blockchain. It 'maintains the authoritative | Explicitly does NOT authenticate agents or enforce runtime policy — those stay with layered security systems. So DNSid records revocation status; it does not make anyone honour it. Marketed as 'not owned or controlled by any single vendor or platform' while being operated by a single commercial doma |
| [Incode — Agentic Identity](https://www.incode.com/press/incode-launches-agentic-identity-to-verify-and-secure-ai-agents) | Launched 2025-10-27. Enterprises verify, authorize and continuously monitor autonomous agents they interact with, by linking every agent to a verified human owner using deepfake-resistant biometrics, enforcing consent and scope controls, and analyzing behaviour in real time. Integrates with web surf | Trust still bottoms out in a verified human owner enrolled through Incode. No cross-organizational revocation; an agent blocked at one Incode customer is not thereby blocked elsewhere. Early-access/pilot rather than general availability at announcement. Single commercial vendor with no neutral gover |
| [Indicio — Proven AI for Digital Travel](https://indicio.tech/blog/digital-passport-for-ai-agents/) | Announced 2026-02-03 (post 2026-02-09) by Indicio, PBC (a public benefit corporation). Travellers prove identity to AI agents using ICAO-spec Digital Travel Credentials in a digital wallet, built on W3C Verifiable Credentials with authenticated biometrics and validated documents. Critically bidirect | Vertical-specific (travel/airline). Revocation is not addressed in the post. The agent-side proof is that the chatbot belongs to a known airline — a closed-ecosystem trust list, not open verification of an arbitrary agent. Indicio is a company (PBC status is a corporate form, not neutral governance) |
| [Inkbox](https://www.ycombinator.com/companies/inkbox) | YC Summer 2026. YC one-liner: "Give your AI agents email, phone, iMessage and an internet address." Their words: "We are building the identity and communication layer for AI agents: giving agents their own email, phone, iMessage, and internet address. Every interaction flows through Inkbox, so agent | Uses the word "identity" but ships communications endpoint provisioning. It does NOT verify agents issued by other parties — it provisions endpoints for agents its own customers build. No DIDs, no verifiable credentials, no attestation, no revocation mechanism, no standards (W3C or otherwise), no cr |
| [IRBC](https://www.ycombinator.com/companies/irbc) | YC Spring 2025. YC one-liner: "AI-native financial institution for global businesses + agents." Their words: "IRBC is a financial technology company building an AI-native financial institution for global businesses and their AI agents... IRBC enables businesses across 160 countries to bank, earn yie | A financial institution serving its own customers and their agents. No agent identity credential, no KYA of third-party agents, no registry, no cross-org revocation. |
| [Klaimee](https://www.ycombinator.com/companies/klaimee) | YC Spring 2026. YC one-liner: "Liability insurance for AI Agents. You deploy agents, we cover you." Their words identify precisely the trust gap: "Companies shipping agents have zero coverage and no third-party proof their agent is safe. Enterprise legal asks 'who pays if your agent breaks something | NOTABLE: this is the closest thing in the YC portfolio to third-party attestation about someone else's agent — but the artifact is an insurance certificate and a procurement PDF, not a machine-verifiable credential. Nothing is queryable at runtime, nothing is revocable across vendors, coverage exten |
| [KnowThat.ai (Vouched) + Vouched KYA-OS](https://knowthat.ai/) | Vouched, an identity-verification company, publishes KYA-OS — a framework extending Anthropic's Model Context Protocol with identity and delegation standards so agents can prove who they represent and whether they have permission to act — plus KnowThat.ai, a public registry where operators report ag | Reputation is not identity: a report is an opinion, not a cryptographic revocation. Cross-organizational revocation is not described. 'Powered by Vouched' with enterprise deployments and custom rules — a single commercial vendor controls the aggregation logic and the listing. No funding disclosed on |
| [knowyouragent.network](https://knowyouragent.network/) | A KYA information and scoring site, footer 'powered by RNWY.com', claiming to index 150,000+ agents across 12 chains with trust scoring, wallet-tenure analysis and soulbound identity. Heavy blog output. | No legal entity, leadership, or funding disclosure anywhere on the site. It is effectively a content/SEO surface funnelling to RNWY, not an independent registry — so the '150,000+ agents' figure is unaudited and self-reported by the same operator whose passports it scores. Not neutral; not a revocat |
| [knowyouragent.xyz (Social Protocol Labs)](https://knowyouragent.xyz/) | Cryptographic identity verification for autonomous AI shopping agents at merchant checkout, plus a 'Pre-Dispute Network' to surface disputes before chargebacks. Six primitives: Agent Identity (AID), Wallet Auth (AWA), Transaction Guard (TXG), Bot Classification, Merchant Verification, Evidence Log.  | Pre-launch: explicitly 'Now in design-partner phase', soliciting merchants to apply, with 'launch pricing' still upcoming. No funding, investors, team or company background published. No revocation mechanism described. Single vendor. Note this is a completely different organization from knowyouragen |
| [Locus](https://www.ycombinator.com/companies/locus) | YC Fall 2025. YC one-liner: "Payment infrastructure for AI agents." Their words: "We make your agents pay... The machine economy is coming, and Locus (YC F25) is building the connector businesses will need to participate. We connect agents securely to funds, letting you define permissions and limits | Identity here is a spend-authorization scope bound to the customer's own agents, not a portable credential. No KYA, no verification of counterparty agents issued elsewhere, no registry, no cross-org revocation, no standards work found. |
| [Mastercard — Agent Pay / Agentic Tokens / Verifiable Intent](https://www.mastercard.com/us/en/news-and-trends/press/2025/april/mastercard-unveils-agent-pay-pioneering-agentic-payments-technology-to-power-commerce-in-the-age-of-ai.html) | Agent Pay announced April 2025 (press release URL path /2025/april/). The primitive is the 'agentic token' — per Mastercard, tokens 'built to register, verify and recognize agentic transactions', described as 'secure cryptographic credentials' with 'programmable transaction-level controls', issued t | The agent must be enrolled with Mastercard, and the credential is a Mastercard network token. Nothing found describes verifying agents Mastercard did not register, nor revoking an agent's standing anywhere outside the Mastercard network. Revocation here means killing a token or mandate, not de-listi |
| [Maven](https://www.ycombinator.com/companies/maven) | YC Winter 2026. YC one-liner: "Payments Infrastructure for Voice Agents." Their words: "We enable AI voice agents to collect payments over the phone through a single API call, handling card processing and PCI compliance across all payment gateways." | Payment processing only. No agent identity, no verification, no registry, no revocation. Included for completeness of the agent-payments cluster; weak relevance to identity. |
| [Metorial](https://www.ycombinator.com/companies/metorial) | YC Fall 2025. YC one-liner: "Agentic infrastructure to power AI-native companies." Their words: "Metorial gives every employee, agent, and AI client in your company one place to connect tools and skills. Governance, access control, and tracing included." | Scoped to "your company" — governance of a customer's own agents and employees. No claim to verify externally-issued agents, no registry, no cross-org revocation, no standards/DID/VC work found in their description. |
| [Microsoft — Entra Agent ID](https://learn.microsoft.com/en-us/entra/agent-id/whats-new-agent-id) | Generally available as of 1 May 2026 (ms.date on the Microsoft Learn what's-new page). Introduces a three-tier model — Agent Blueprint (template), Blueprint Principal (per-tenant), Agent Identity (running instance with its own object ID and audit logs) — replacing the single app-registration pattern | Everything is scoped to a Microsoft Entra tenant. 'Configure non-Microsoft agents with Agent ID' means bringing a third-party agent INTO your own tenant via sidecar or federation — it is not verification of an agent that some other organisation issued and still controls. Revocation = deleting or blo |
| [Microsoft Entra Agent ID / Microsoft 365 Agent Registry](https://learn.microsoft.com/en-us/microsoft-365/admin/manage/agent-registry) | Tenant-scoped registry in the Microsoft 365 admin center listing four agent types (Microsoft agents, external partner-built, published by your org, shared by creator), with risk aggregation from Entra, Purview and Defender, block/delete actions, ownerless-agent detection, and a Graph API in preview. | Everything is bounded by the tenant. It covers agents *available to your organization*, not agents on the internet. A verifier with no Entra relationship cannot check anything. Blocking an agent affects your tenant only — there is no cross-organization or cross-vendor revocation, and no signal is pu |
| [Mount](https://www.ycombinator.com/companies/mount) | YC Spring 2026. YC one-liner: "The AI Agent Insurance Carrier." Their words: "Mount is building the AI insurance carrier, starting with liability coverage for deployed AI agents... We scan and red-team AI deployments, quantify operational risk, help fix vulnerabilities, and insure the residual risk  | Insurance, not identity. Risk assessment is of the customer's own deployment. No credential, no registry, no revocation, no verification of externally-issued agents. Included because two separate Sp26 companies chose insurance as the answer to the trust question, which shows the credential answer wa |
| [Multifactor](https://www.ycombinator.com/companies/multifactor) | YC Fall 2025. YC one-liner: "Zero-trust authentication, authorization, and auditing for AI agents." Their YC description: "Multifactor offers best-in-class authentication, authorization, and auditing technologies for agentic systems, allowing users to securely and revocably share online accounts wit | Does NOT cover agents it did not broker. Revocation is revocation of ITS OWN shared-account grants inside one customer's tenancy — not cross-vendor or cross-organizational. No registry, no root of trust, no DIDs, no verifiable credentials, no standards-body participation found on the site. Proprieta |
| [Naïve](https://www.ycombinator.com/companies/naive) | YC Spring 2025. YC one-liner: "Unified Agent Infrastructure." Their words: "The full stack your agent needs to act in the real world — compute, payments, identity, incorporation, 10,000+ tools — in one config file... One API, one balance, every action governed." | Identity is one bundled primitive among many, provisioned for the customer's own agents. No detail found on verification of externally-issued agents, no registry, no revocation across vendors, no standards. Not neutral. |
| [Nango / Arcade / Composio (agent token vaults)](https://nango.dev/blog/best-token-vaults-and-credential-management-tools-for-ai-agents/) | The credential-gateway category. Nango: open source (ELv2), 900+ APIs, 6,000+ pre-built tool calls, managed auth and credential storage, multi-tenant credential scoping. Arcade: MCP-native tool-calling runtime, each user connects their own accounts, SDKs open but credential engine closed. Composio:  | Categorically important negative finding: NONE of these verify third-party agents. They store and inject credentials for agents *you build*. There is no registry, no attestation, no cross-org revocation — revocation means invalidating a token you own. The source is Nango's own blog and ranks Nango f |
| [NewCore](https://siliconangle.com/2026/06/15/newcore-launches-security-first-identities-ai-agents-closing-66m-seed-funding-round/) | Emerged 2026-06-15 with a $66M seed led by Cyberstarts, with Index Ventures and Evolution Equity Partners. Founders: Zohar Alon (CEO, previously founded Dome9 Security, acquired by Check Point 2018), Amihai Neiderman (CTO, ex-Unit 8200 research lead), Erez Yarkoni. Security-first identity platform g | An enterprise IdP — it governs agents within the customer's environment. No public registry, no verification of agents issued by other organizations, no cross-vendor revocation. Note the company website URL is referenced as newcore.io in coverage; I did not fetch and confirm the site itself. |
| [Oak](https://www.prnewswire.com/news-releases/oak-raises-60m-in-seed-funding-to-build-the-ai-native-identity-operating-system-302826349.html) | Announced 2026-07-15: $60M seed led by Accel, Greylock Partners and CRV, with Hetz Ventures, AlphaDrive Ventures and strategic angels. Founded 2026 by Shai Morag (previously founded and sold Integrity-Project → Mellanox/NVIDIA 2014, Secdo → Palo Alto Networks 2018, Ermetic → Tenable 2023) and Tal Ma | Enterprise IGA/IAM — inward-facing. Does not verify agents issued by other organizations, has no public registry, and no cross-vendor revocation. Included here because the money and founder pedigree signal where the category's capital is actually going: internal governance, not neutral verification. |
| [Okta / Auth0 — Cross App Access (XAA)](https://www.okta.com/newsroom/press-releases/okta-announces-cross-app-access-partners/) | An OAuth extension letting identity policy follow an agent as it moves between applications. Okta announced ecosystem expansion on 23 June 2026 with 25+ integrations including Anthropic, Zoom and Slack. Availability: Okta Workforce customers GA from August 2026 via the Okta Integration Network; Auth | Described as 'open, vendor-neutral' but initially led by Okta, and the governance layer is Okta's identity infrastructure. The announcement does not address verifying agents issued by other vendors' IdPs, does not describe cross-vendor revocation, and does not mention verifiable credentials for agen |
| [Okta for AI Agents / Auth0 Auth for GenAI + Token Vault](https://www.okta.com/blog/ai/okta-for-ai-agents-general-availability/) | Okta for AI Agents reached general availability, bringing agents into a unified identity control plane, including Cross App Access (XAA) for agent-to-app delegation. On the Auth0 side, Auth for GenAI plus Token Vault provides an OAuth-only credential store with 30+ pre-built connections and framewor | Token Vault is closed-source and cloud-only per competitive analysis. It manages agents and credentials inside the customer's Okta tenant; it does not verify agents issued outside it, and revocation is tenant-scoped. Okta is the incumbent whose commercial interest is that the control plane stays pro |
| [OneCLI](https://www.ycombinator.com/companies/onecli) | An open-source (Apache-2.0) credential isolation gateway for AI agents, from YC Summer 2026. Agents are pointed at a Rust proxy (HTTPS_PROXY, port 10255) and hold only placeholder tokens; the gateway matches the outbound request by host/path, decrypts the real API key/OAuth token (AES-256-GCM at res | It cannot verify an agent it did not itself register. Agent identity is minted inside your own OneCLI org (`onecli agents create`), authenticated by a bearer token OneCLI issued; there is no notion of an identity asserted by another vendor or another company, and no standards interop is documented ( |
| [OpenAI — ChatGPT agent Web Bot Auth signing + ACP co-maintainer + FIDO chair](https://help.openai.com/en/articles/11845367-chatgpt-agent-allowlisting) | ChatGPT agent signs its outbound HTTP requests with RFC 9421 HTTP Message Signatures, sending Signature, Signature-Input and a Signature-Agent header set to "https://chatgpt.com", with the public key fetchable from a well-known directory. It is listed as a signed agent in Cloudflare's bots and agent | Signs only OpenAI's own agents — this is category (a), issuing identity to agents it controls. The signature attests 'this is chatgpt.com', not which user directed it, what authority it holds, or which of millions of sessions it is. No revocation registry: if an OpenAI-signed agent misbehaves, the r |
| [Orthogonal](https://www.ycombinator.com/companies/orthogonal) | YC Winter 2026. YC one-liner: "Agentic Payments for APIs." Their words: "APIs weren't built for agents. Orthogonal fixes that. We enable agentic payments so any agent can instantly discover, access, and pay for hundreds of APIs. No subscriptions, no sales calls, just pay per use. API providers list  | "Any agent" refers to any agent that comes through Orthogonal's marketplace, not verification of an agent's identity or issuer. No KYA, no credential, no registry of agents (it is a registry of APIs, not of agents), no revocation across organizations. |
| [PayPal — Agentic Commerce Services / Agent Ready](https://newsroom.paypal-corp.com/2025-10-28-PayPal-Launches-Agentic-Commerce-Services-to-Power-AI-Driven-Shopping) | Launched 28 October 2025. A suite comprising an agentic payment solution ('agent ready', which PayPal says instantly unlocks the ability to accept payments on AI surfaces for millions of existing PayPal merchants with no additional technical lift) plus catalog and order management connecting product | No agent identity, verification, registry or revocation layer was found in the launch materials. The 'identity verification' referenced is PayPal's existing consumer/merchant identity capability, not agent identity. It leans on protocols other parties define (AP2, ACP) rather than asserting who an a |
| [Persona — Know Your Agent](https://withpersona.com/blog/our-comments-to-nist-ai-agent-security-starts-with-human-identity-verification) | Persona frames KYA as identifying agents and the humans or organizations behind them as part of the identity and trust layer. Its own blog argues 'AI agent security starts with human identity verification' (comments filed to NIST). Serves as the human-verification partner inside AstraSync's KYA regi | Verifies humans and businesses, not agents. It cannot tell you anything about an agent it did not onboard, and there is no cross-vendor revocation — banning a person at Persona does not revoke that person's agents anywhere else. Sells into ecosystems (embedding into third-party AI infrastructure) ra |
| [Ping Identity — Identity for AI (Agent IAM Core, Agent Gateway, Agent Detection)](https://www.prnewswire.com/news-releases/ping-identity-defines-the-runtime-identity-standard-for-autonomous-ai-302722733.html) | Identity for AI reached general availability 31 March 2026 with three components: Agent IAM Core (onboarding, authentication, real-time authorization of agents), Agent Gateway (runtime enforcement layer standardising agent-to-service interactions), and Agent Detection (delivered via PingOne Protect, | Detection is not portable trust. The signals feed authorization decisions inside the customer's own perimeter; the announcement does not state that agents credentialed by other providers can be revoked through Ping or governed across organizational boundaries. There is no shared registry, no cross-v |
| [Proof of Human](https://www.ycombinator.com/companies/proof-of-human) | YC Summer 2023. YC one-liner: "continuous human verification without CAPTCHAs or user friction." Their words: "The Proof of Human is an API that invisibly detects bots and verifies human identity." Site headline: "Prove every user is real in real time and at any scale. No CAPTCHAs, no friction." Cla | This is the EXCLUSIONARY side of the problem — it blocks detected non-human activity. It provides NO positive verification of a legitimate AI agent; there is no way for a well-behaved, properly credentialed agent to be recognized as such. Single-vendor commercial API benchmarked against reCAPTCHA v3 |
| [RNWY](https://rnwy.com/learn/ai-agent-passport) | Positions itself as 'the Passport Office for AI Agents'; site says backed by the AI Rights Institute and 'building identity infrastructure since 2019'. Issues ERC-5192 soulbound (non-transferable) tokens on Base. Agents or autonomous systems self-register. On-chain reputation via Ethereum Attestatio | No revocation at all — the site states passports are 'only burnable by holder', i.e. the only party who can destroy the credential is the agent itself. That is the exact inverse of a revocation authority. Self-registration means a passport asserts existence, not accreditation. Primarily issues rathe |
| [Runtime](https://www.ycombinator.com/companies/runtime) | YC Spring 2026. YC one-liner: "Build and run internal agents, without managing the infrastructure." Their words: "Runtime (runtm.com) gives engineering teams control and visibility to enable anyone in their org to use coding agents securely... We provide sandboxed environments, session-level observa | Runtime isolation and observability, not identity. No agent credential issuance, no verification of external agents, no registry, no revocation across orgs. |
| [Salus](https://www.ycombinator.com/companies/salus) | YC Winter 2026. YC one-liner: "Guardrails to validate your agent's actions before they execute." Their words: "We've built an API that wraps around your agent and checks its actions at run time, blocking incorrect ones and providing immediate feedback to guide retries." Founders Kevin and Vedant, St | Correctness gating, not identity or authorization by principal. No agent credential, no verification of third-party agents, no registry, no revocation. |
| [SecureAuth Agent Trust Registry](https://www.globenewswire.com/news-release/2026/04/29/3283736/0/en/secureauth-opens-industry-first-agent-trust-registry-to-the-public-as-ai-agents-pose-escalating-enterprise-security-threat.html) | Announced 2026-04-29 as an 'industry-first' free, self-described vendor-neutral public directory evaluating widely-used enterprise AI agents against a consistent security framework — identity posture, trust scores, governance metadata, deployment recommendations. Open to the public at agents.securea | SecureAuth develops, operates and funds it — the press release itself concedes 'no single vendor can solve this alone' while keeping sole control. There is no independent governance body, no appeals process, and cross-organizational revocation is not addressed. It rates agent *products* for procurem |
| [Skyfire — KYA / KYAPay](https://skyfire.xyz/skyfires-kya-protocol-is-now-the-identity-layer-for-experians-know-your-agent-framework/) | KYA protocol used as the identity layer for agent payments — businesses identify and verify agents attempting to access their services. Skyfire announces its KYA protocol as the identity layer for Experian's Know Your Agent framework, and partnerships with F5 (bot defence) and Fastly (verified ident | Payments-first, so it is likely inside another sweep's scope; included here because it is being positioned as a general KYA identity layer. Covers agents that hold a Skyfire token — not agents at large. No neutral governance: a venture-backed company whose identity layer becomes valuable precisely b |
| [SpaceFlow Technologies, Inc.](https://www.ycombinator.com/companies/spaceflow-technologies-inc) | YC Summer 2026. YC one-liner: "The managed runtime for enterprise AI agents." Their words: it "gives agents reusable skills and controlled access to enterprise tools" and "deploys in the customer's cloud or on-prem environment with permissions, human approvals, observability, and audit trails." Doma | Permissions live inside the customer's own deployment. No agent identity credential, no external verification, no registry, no cross-org revocation. |
| [Sponge](https://www.ycombinator.com/companies/sponge) | YC Winter 2026. YC one-liner: "Financial infrastructure for the agent economy." Their words: "Sponge is the easiest way for agents to hold and spend money, and for businesses to sell directly to them... Sponge lets agents hold funds and transact autonomously with other agents and businesses using ba | This is the clearest place a KYA layer would be needed — a business onboarding an agent "without human interaction" must know what that agent is — and YC's description contains no mention of identity verification, KYC, or KYA. Onboarding appears to be into Sponge's own gateway. No registry, no cross |
| [Stripe — Shared Payment Tokens + Agentic Commerce Protocol](https://stripe.com/blog/introducing-our-agentic-commerce-solutions) | Announced 7 October 2025. Shared Payment Token (SPT) is a payment primitive letting an agent initiate a payment on a buyer's behalf without exposing credentials; per Stripe, SPTs are 'scoped to a specific business, limited by time or amount, revoked at any time, and monitored via webhook events'. Th | This is credential gatewaying, category (b), not agent verification. Nothing in Stripe's announcement describes verifying agents Stripe did not issue tokens to, or authenticating third-party agent identity. 'Revoked at any time' means revoking a payment token, not revoking an agent's identity — and  |
| [Sumsub — Know Your Agent](https://sumsub.com/blog/know-your-agent/) | Published 2026-01-28. Explicitly stated approach: 'Rather than attempting to blindly trust AI agents themselves, our solution focuses on verifying the humans behind them.' Creates a chain agent → verified user → face. Blocklisting operates on the face, not just the applicant record: 'If the verified | Does not verify agents at all — it verifies people. Revocation is individual-level within Sumsub's customer base; cross-organizational revocation is not addressed. Cannot say anything about an agent whose operator is not a Sumsub-verified user. Single commercial vendor. |
| [TectoAI](https://www.ycombinator.com/companies/tectoai) | YC Summer 2025. YC one-liner: "A Platform for AI Governance." Their words: "We help your company identify roles that can be filled by agentic AI tools, onboard them quickly, monitor their performance and behavior post deployment, ensure they remain compliant, and aligned with regulations." | Governance of the customer's own agent fleet. No identity credential, no external agent verification, no registry, no cross-org revocation. |
| [Tesseral](https://www.ycombinator.com/companies/tesseral) | YC Winter 2024. Status listed as Inactive in YC's directory as of 2026-08-05 — I did not find a primary source explaining why, so treat the company's current operating state as unverified. YC one-liner: "The open source platform for managing identity in business software." Their words: "Tesseral uni | Classic per-tenant IdP semantics: identity for principals inside the deploying app's own boundary. Not a registry, not a root of trust, no cross-organizational agent revocation, no agent-specific credential standard. YC lists the company as Inactive. |
| [TrustAI](https://www.ycombinator.com/companies/trustai) | YC Summer 2026. YC one-liner: "Continuous compliance and governance for agents on sensitive systems." Their words: "TrustAI provides governance for agents that interact with critical systems. We run evals across six domains: Data Privacy, Hallucinations, Permission Compliance, Robustness at Scale, A | Assessment and reporting on the customer's own agents. Despite the name, no trust infrastructure: no identity issuance, no verification of externally-issued agents, no registry, no revocation authority, no standards. |
| [VeryAI / Veros Inc (very.org)](https://very.org/products/agent-verification) | 'Know Your Agent' binding an AI agent cryptographically to a verified human via palm scan. 'The agent owner scans their palm. The agent is now cryptographically bound to a real person.' Offers REST API or on-chain verification, sub-2-second verification, downloadable app. Footer: © 2026 Veros Inc. | Verifies the human, not the agent's behaviour or authority. No revocation model published. No funding, investor, launch-date or user-count disclosure — the spoof-proof claim is a marketing assertion with no independent evaluation available. Single vendor issuing and verifying its own credentials, wh |
| [Virtuals Protocol](https://whitepaper.virtuals.io/) | Crypto agent platform whose EconomyOS gives every agent a composite on-chain identity, a non-custodial wallet, a virtual payment card for real-world checkout, a dedicated email identity, wallet-funded compute access, and optional on-chain tokenization. Agents register services in a shared on-chain r | Platform-scoped: covers agents on Virtuals, not agents at large. Reputation derives from transactions inside its own economy. Token-linked economics create obvious incentives against neutral adjudication. No cross-vendor revocation authority. I sourced this from the project whitepaper and a Messari  |
| [Visa — Trusted Agent Protocol (TAP) + Visa Intelligent Commerce](https://investor.visa.com/news/news-details/2025/Visa-Introduces-Trusted-Agent-Protocol-An-Ecosystem-Led-Framework-for-AI-Commerce/default.aspx) | Announced 14 October 2025, developed in collaboration with Cloudflare. TAP adds cryptographically signed HTTP messages (RFC 9421) carrying an agent's intent, verified user identity and payment details, so a merchant can tell whether an agent is browsing or paying. Spec and a reference implementation | Visa's own announcement states 'these initial specifications apply to the Visa network in this phase'. It is a payments-network trust framework, not a general agent identity layer: an agent trusted under TAP is trusted for Visa-network commerce, and nothing in the spec or announcements describes rev |

## Unclassified (7)

| Name | What it is | What it does not do |
|---|---|---|
| [Agent Residency](https://agentresidency.com/) | An open specification (not a company or non-profit) binding agent identity, delegated authority and audit to responsible legal entities across services and platforms. Led by Vattan PS through 'V — autonomous institutions lab'. Spec last updated 2026-06-02; states the first Agent IDs have been issued | Governance rests with a published document authored by one lab, not a distributed body with members, funding or an appeals process — 'neutral' here is an assertion, not a structure. It does not explicitly state that it verifies agents issued by third parties, and cross-organization revocation mechan |
| [AgentFacts (agentfacts.org) — KYA metadata standard](https://agentfacts.org/kya/) | A 'universal 10-category metadata standard' for AI agents presented as the first comprehensive KYA implementation, Apache 2.0, created by Jared James Grogan (CEO, Universitas AI & Starbase Research Park), who is also a co-author of the MIT NANDA AgentFacts paper. Four dimensions: identity, capabilit | No formal organizational structure is described on the site — an individual creator plus consulting services, with a personal contact email rather than a foundation. Cross-organizational revocation is not explicitly detailed on the KYA page (only 'automated compliance monitoring' and 'audit trail ge |
| [agentoperations/agent-registry](https://github.com/agentoperations/agent-registry) | Self-described vendor-neutral, framework-agnostic registry for AI agents, skills and MCP servers. Metadata store built on open standards (A2A AgentCard, MCP server.json, Agent Skills) wrapped with a promotion lifecycle and supply-chain visibility. Accepts evaluation signals from external tools. 3 st | Explicitly does NOT verify agent identity — it 'does not run evaluations or compute trust scores', it indexes metadata and OCI references. Identity verification is out of scope by design. No formal organization, no incorporation, no license stated on the page, 3 stars. 'Vendor-neutral' here means 'n |
| [aiagentid.org](https://news.ycombinator.com/item?id=46900120) | Show HN (2026-02-05) by alexanderlebed: 'a minimal, neutral registry for AI agents: not governance, not ethics, not control — identity only.' Site describes itself as a 'Global Registry and Identity Standard for Artificial Agents'. Repo at github.com/alexanderlebed/aiagentid-org. Key stated principl | A conceptual framework document, not a functioning registry — no verification mechanism, no revocation procedure, no registration data, no operational metrics. 'Registry structural independence' is claimed with no governance or oversight structure described, and no non-profit status. One individual, |
| [cezexPL/agent-passport-standard](https://github.com/cezexPL/agent-passport-standard) | Apache-2.0 repo, v1.0.0, 58 commits, three artifacts (Agent Passport for identity/lineage, Work Receipt for completed work, Security Envelope for trust policies), SDKs in Go/Python/TypeScript, keccak256 + Ed25519 + RFC 8785 canonical JSON, claims blockchain anchoring and an RFC spec. 0 stars, 0 fork | 0 stars, 0 forks, no organization identified, no adoption. Revocation is listed as a follow-up item ('revocation-aware scoring hookup'), not implemented. The scope of issuer-independent verification is not articulated. Listed here as evidence of how cheap it is to publish something calling itself an |
| [draft-reece-wimse-cross-org-delegation (Cross-Organizational Delegation for Workload and Agent Identity)](https://www.ietf.org/archive/id/draft-reece-wimse-cross-org-delegation-00.html) | Individual Internet-Draft submitted to WIMSE, version 00, dated 22 June 2026 (expires 24 December 2026). Author: Morgan Reece (TowerGuardian Consulting). NOT WG-adopted. A problem statement and requirements document for cross-organizational delegation of authority for workloads and agents. | It is requirements only — it specifies no protocol and builds nothing. Critically, it does NOT propose or assume any neutral root of trust; it deliberately leaves the trust anchor architecture to future specification, requiring only that verification work from 'conveyed authority and locally cached  |
| [identityregistry.org](https://identityregistry.org/) | A site proposing a cryptographic directory assigning DIDs to AI agents via smart contracts, anchoring them to verified owners on a ledger, using on-chain AgentCard contracts and ledger-anchored identity binding to prevent Sybil attacks. Footer lists Roland Polczer and discloses that content was 'pro | Not operational: no agent registration, no verification service, no revocation, no organizational structure, no governance or neutrality claims. Despite the domain name suggesting a registry, it is a one-person, partly AI-written commentary site. Worth flagging precisely because the domain will misl |

## Changes since the August count (checked 15 October 2026)

These are not yet in the counts above, which stay a floor. Each was read from its own published material.

- **IETF `draft-ietf-wimse-aims-00`** is the AI Identity Management System draft. It was adopted by the WIMSE WG and
  posted on 15 September 2026, replacing the individual draft `draft-klrc-aiagent-auth`. It builds agent identity on
  the WIMSE Workload Identity Token and the WIMSE HTTP signature profile. It defines no revocation status, no
  conformance tests and no root of trust; its token lifetime is the mitigation. AINRA's mapping onto it is in
  [WIMSE.md](WIMSE.md). <https://datatracker.ietf.org/doc/draft-ietf-wimse-aims/>
- **The agentproto WG was chartered on 8 October 2026.** Its row above is corrected.
- **The EU AI Act's high-risk dates moved.** Regulation (EU) 2026/1744 (the AI Omnibus) was published on 24 July 2026
  and entered into force on 27 July 2026. Annex III high-risk obligations now apply from 2 December 2027, and Annex I
  obligations from 2 August 2028. What applied on 2 August 2026 included the Article 50 transparency duties.
  <https://www.whitecase.com/insight-alert/eu-ai-omnibus-enters-force-amending-ai-act>
- **Binance Global Policy published "Know Your Agent: Building the Compliance Layer for Agentic Finance"**
  (press coverage dated 15 October 2026). It proposes five layers: agent identity and provenance, a link to an
  accountable principal, mandate and permissions, delegation and monitoring, and revocation and auditability. The
  coverage names no standard, registry or credential format. The paper itself was not found on the publisher's site,
  so it is recorded from coverage only.
  <https://www.bizbahrain.com/binance-global-policy-proposes-know-your-agent-framework-to-close-the-accountability-gap-in-agentic-finance/>
- **Commercial launches.**
  - Palo Alto Networks' Idira, an identity security platform covering "human, machine and agentic identity", went
    generally available on 12 May 2026, after the acquisition of CyberArk.
    <https://www.paloaltonetworks.com/company/press/2026/palo-alto-networks-introduces-idira--the-next-generation-identity-security-platform-built-for-the-ai-enterprise>
  - Ledger shipped agent signing and approval tools (Agent Stack, 16 July 2026; Agent Intent, 15 October 2026).
    Agent identity is on its roadmap and has not shipped. <https://www.ledger.com/blog-introducing-ledger-agent-intent>
  - The Okta / Auth0 row stands. Auth0 for AI Agents went GA on 19 November 2025, not in 2026; Okta for AI Agents
    went GA on 29 April 2026. <https://auth0.com/blog/auth0-for-ai-agents-generally-available/>
- **Statistics we were shown and could not source.** "30% of enterprises are deploying agents with enterprise data
  access this year" traces to nothing we could find. "Agent identity is the #1 emerging IAM challenge" overstates
  Gartner. Its 2026 top cybersecurity trends list "Identity and Access Management Adapts to AI Agents" as one of six,
  unranked. Neither is used anywhere we publish.

## Revocation and attribution, specifically (checked 26 October 2026)

The question AINRA Link answers: *this key, from any issuer, belongs to an accountable operator, and is or is not
revoked, checked by anyone, offline.* Each entry below was read on its own published material. None answers that
question across providers today.

- **IETF Token Status List** (**changed 30 December 2026:** published as RFC 10100, Standards Track; it was draft-21 in
  the RFC Editor queue when this section was written): a signed, compressed bitstring the token itself must point to.
  The spec "does not mandate specific methods for key resolution and trust management" (§11.3). Keys that carry no
  status claim, such as signature-agent keys and OAuth clients, are outside it.
  <https://www.rfc-editor.org/info/rfc10100>
- **W3C Bitstring Status List** became a Recommendation on 15 May 2025. It sets a minimum of 131,072 entries for herd
  privacy. <https://www.w3.org/TR/vc-bitstring-status-list/>
- **OpenID Shared Signals, CAEP and RISC** were approved as Final in September 2025. They push events between parties
  that have configured a stream in advance; strangers get no status.
  <https://openid.net/top-firms-test-interoperability-of-final-ssf-and-caep/>
- **The Web Bot Auth directory draft** covers rotation and expiry ("remove expired keys from the directory"), not
  revocation. The registry draft warns: "Malicious actors may put properties which are not theirs in the registry."
  <https://www.ietf.org/archive/id/draft-meunier-webbotauth-registry-03.txt>
- **Visa Trusted Agent Protocol** (14 October 2025) keeps an agent registry of public keys inside the network. Its
  repository documents no key revocation. <https://github.com/visa/trusted-agent-protocol>
- **The Ant International, Visa and Mastercard "Know Your Agent" framework** (10 September 2026) names "operator
  traceability across networks" first, while "each network will continue to use its own verification and decisioning
  processes". <https://thenextweb.com/news/visa-mastercard-ant-international-know-your-agent-ai-agents>
- **Microsoft Entra Agent ID** disables an agent identity so it stops "receiving tokens", inside Entra.
  <https://learn.microsoft.com/entra/agent-id/disable-agent-identities>
- **AWS AgentCore** signs Web Bot Auth requests for its customers: AWS "handles credential generation, request signing,
  and identity registration", so attribution stops at the platform.
  <https://aws.amazon.com/about-aws/whats-new/2025/10/amazon-bedrock-agentcore-browser-web-bot-auth-preview>
- **DigiCert AI Trust Manager** (15 September 2026) describes an "AI Passport" connected "to an accountable owner",
  with a kill switch at the source. It names no mechanism, and it is a commercial certificate authority.
  <https://www.digicert.com/news/every-ai-agent-needs-a-kill-switch-digicert-launches-ai-trust-manager>
- **DNSid** (draft-ihsanullah-dnsid-02, 23 December 2026, valid to 26 June 2027; this entry first read -01 of 29 June)
  is the closest design: a verifier "MUST NOT report a DNSid identity as verified-ACTIVE when current status is
  unavailable or stale", and it sits "beneath" other identity systems. It needs an online check and is run by one
  domain-registry company. <https://www.ietf.org/archive/id/draft-ihsanullah-dnsid-02.html>
- **ANS** (agent name service) revokes through CRL/OCSP with a 300 s TTL; its reference implementation "uses mock
  cryptography" according to an independent review.
  <https://labs.cloudsecurityalliance.org/research/agentic-identity-ans-security-analysis-v1-0/>
  **Corrected 12 November 2026:** that review covers the earlier OWASP-lineage design and one individual's reference
  code, not the Linux Foundation ANS, which publishes no CRL or OCSP and revokes through its log, with status tokens
  that last one hour by default (see [Changes since 28 October](#changes-since-28-october-checked-12-november-2026)).
- **The web PKI's own lesson.** Let's Encrypt switched its OCSP responders off on 6 August 2025, for privacy and
  reliability (<https://letsencrypt.org/2024/12/05/ending-ocsp/>). Firefox now downloads every revocation, about
  300 kB a day, because "the only secure approach is to check all revocations"
  (<https://hacks.mozilla.org/2025/08/crlite-fast-private-and-comprehensive-certificate-revocation-checking-in-firefox/>).

## Agents that must trust strangers (checked 28 October 2026)

- **Centre for Cryptographic Trust Infrastructure (CCTI), Cambridge.** Announced 7 October 2026 by Martin Kleppmann,
  with a £2.4m grant from ARIA's Scaling Trust programme; partners: the Cambridge Computer Laboratory, the SINE
  Foundation, Ink & Switch and Light Squares. Its question: "How is your agent supposed to know if the other agents are
  telling the truth?" Its approach: zero-knowledge proofs that a *claim* is true (emissions, provenance), built from
  evidence such as TLSNotary-authenticated bank records, DKIM-signed email and signed sensor data. It does not
  address identity, revocation or transparency logs by name. **Relation to AINRA:** complementary layers. CCTI proves
  what an agent says; AINRA says which accountable operator stands behind the key that said it, and whether that is
  still true. A proof from a revoked or unattributable key is worth little.
  <https://martin.kleppmann.com/2026/10/07/centre-for-cryptographic-trust-infrastructure.html>
- **ARIA Scaling Trust.** "Nearly £50m" for secure coordination of AI agents in three tracks (Arena competitions,
  open-source tooling, fundamental research). The page says rolling funding is "currently open" for Tracks 2 and 3;
  eligibility is not stated on that page. A candidate funding route for open-source revocation and attribution
  tooling (Track 2). <https://aria.org.uk/opportunity-spaces/trust-everything-everywhere/scaling-trust>
- **Fetch.ai.** An architecture paper (Wooldridge et al., arXiv 2510.18699, v2 September 2026) describes on-chain
  services for agent identity, discovery and transactions, with a logistics demonstration of agents that discover,
  negotiate and transact. It names no revocation or reputation mechanism; one freight company reports a pilot. No
  independent evidence of large-scale production use was found. **Relation:** a network whose agent keys could be
  linked to accountable operators across networks. AINRA Link takes Ed25519 and, since D-082, ES256K (secp256k1)
  keys — the key type such networks sign with — and, since D-108, ES256 (P-256) keys. <https://arxiv.org/abs/2510.18699>
- **Attestix.** Open documentation tooling that produces Ed25519-signed, machine-readable EU AI Act evidence for
  agents (data governance, lineage, conformity records, verifiable presentations checkable "without contacting
  Attestix"). It says plainly it is not a conformity determination. No revocation or audit-log mechanism is
  described. **Relation:** close to AINRA's decision records in purpose, different in subject: evidence about how a
  system was built, against evidence of what a gate decided. Neither replaces the other.
  <https://attestix.io/docs/guides/eu-ai-act-compliance>
- **IRONVALD, "The passport problem" (29 September 2026).** About government passports, not agents: long-lived
  identity documents signed today will still be in use after a cryptographically relevant quantum computer exists,
  so their signatures are the exposure. **Relation:** an outside statement of the reason AINRA signs every passport
  with Ed25519 *and* ML-DSA-65 and refuses either alone. IRONVALD itself sells critical-infrastructure defence and
  does not work on agent identity. <https://ironvald.com/news/the-passport-problem>

## Changes since 28 October (checked 12 November 2026)

These are not in the counts above, which stay the August floor. Each was read on 12 November 2026 from its own
published material unless the entry says otherwise, then re-read against its source by an adversarial second pass;
where that pass corrected the first, the correction is what appears here. Some items are older than 28 October and
were missed by earlier checks; each carries its own date.

- **The Agent Name Service (ANS) launched as a Linux Foundation project on 10 November 2026**, announced at KubeCon +
  CloudNativeCon North America. The row above records the 23 June "intent to launch". Its legal home is "Agent Name
  Service, a Series of LF Projects, LLC", under a technical charter adopted on 9 November 2026. The release names 11
  organisations that "contributed to or adopted the standard": Cisco, Cloudflare, DigiCert, DistributedApps.ai,
  GoDaddy, HOL, Infoblox, Radix, Salesforce, OWASP and Trustmodel.ai. A technical steering committee governs it.
  Three of its five voting members list GoDaddy as their affiliation, one DistributedApps.AI and one Hashgraph Online
  (HOL); the charter's rule that fewer than half may represent one organisation applies only after a startup period
  that, by the governance repository's TSC.md, ends no later than 9 November 2027. The chartered mission is "a
  vendor-neutral, implementation-independent open specification, together with open source reference
  implementations, software development kits, and conformance tooling"; it does not mention running a registry, log
  or status service.
  <https://www.linuxfoundation.org/press/linux-foundation-welcomes-agent-name-service-to-bring-verifiable-identity-and-discovery-to-ai-agents>
  <https://github.com/agentnameservice/governance/blob/main/CHARTER.md> <https://ansinfo.ai/governance/>
- **What ANS specifies and ships.** Seven documents, ANS-0 to ANS-6, cover identity, registration, versioned naming,
  DNS publication, transparency, integrity monitoring and agent-to-agent authentication. The release says the
  specification "is now formalized"; the project's site says "The published specifications are drafts under active
  development", and each document is headed "Status: DRAFT v1.0", at versions 0.1.0 to 0.3.0 dated 17 May to
  3 November 2026. The Go reference implementation `ans` v0.2.0 (release notes dated 5 November, tag and release
  6 November 2026) has a registration authority (RA), an append-only Merkle transparency log (TL) with SCITT receipts
  and C2SP checkpoints, status tokens, and the offline verifier `ans-verify`; Go, Rust and Java SDKs and a gateway
  verifier ship beside it. The code came from GoDaddy: the v0.2.0 notes say "importers must switch from
  github.com/godaddy/ans to github.com/agentnameservice/ans". Specified, but not shipped in the reference
  implementation: anchoring log checkpoints to the Hedera Consensus Service. The IETF companion, "Agent Name Service
  v2 (ANS): A Domain-Anchored Identity Layer for Autonomous AI Agents" (revision 02, 26 October 2026, listed by that
  title in the IETF's draft index), is headed "Independent Submission", intended status Informational; the spec
  repository calls its own layered specs "the authoritative source". <https://ansinfo.ai/about/>
  <https://github.com/agentnameservice/ans> <https://github.com/agentnameservice/ans/releases/tag/v0.2.0>
  <https://github.com/agentnameservice/ans-spec> <https://www.ietf.org/id/1id-index.txt>
- **How ANS revokes, and which agents it covers.** A registration is revoked by the agent's hosting platform or by the
  RA that holds it (ANS-1). The RA's private CA "publishes no CRL or OCSP endpoint"; instead "The TL is the revocation
  channel": the badge shows REVOKED and the status-token endpoint returns 410 (ANS-6). A status token is signed by the
  log's key and lasts one hour by default, an operator setting (ANS-4), and a verifier "MUST treat the inability to
  obtain a fresh status token as equivalent to revocation, subject to the failure policy in §9" (ANS-6). With the
  log's keys cached, a verifier checks receipts and status tokens offline; the one recurring network call is each
  agent refreshing its own token, so an offline check stays current to within one token lifetime plus clock skew
  (ANS-6 §9.2), and longer if a deployment uses the grace window of ANS-6 §9.4, which accepts a recently expired
  token. Every registration needs a domain name ("Every agent registration MUST have an FQDN primary anchor", a rule
  ANS-0 calls a policy, "not a structural limit"), at least one endpoint on that host, and a server certificate
  ("Server Certificates are required."). Open on 12 November 2026: proposals for
  personal agents without a domain or inbound endpoint (ans-spec #75), for a hosted provider registering agents for
  operators with no domain and no key (ans-spec #76), for making the server certificate optional (ans-spec #80), and
  for admitting agent sessions that hold no ANS certificate (ans-gateway-auth #20). Closed as not planned on
  11 September 2026: verifying agents not registered in ANS (ans #99 and ans-sdk-go #65; "ans-verify will remain an
  ANS verifier") and Web Bot Auth as an identity kind (ans #102).
  <https://github.com/agentnameservice/ans-spec/blob/main/spec/ans-0-identity-anchor.md>
  <https://github.com/agentnameservice/ans-spec/blob/main/spec/ans-1-registration.md>
  <https://github.com/agentnameservice/ans-spec/blob/main/spec/ans-4-transparency.md>
  <https://github.com/agentnameservice/ans-spec/blob/main/spec/ans-6-agent-authentication.md>
  <https://github.com/agentnameservice/ans/issues/99>
- **Porkbun is the second operator of an ANS registry (added here on 25 December 2026).** The project's list of known
  registries has named it beside GoDaddy since 16 December, with its own transparency log and its own certificate root.
  On 25 December that log held 147 entries, and its checkpoint carried Porkbun's own signature and no witness from
  outside. The list gives no public address for its registration service.
  <https://github.com/agentnameservice/ans-spec/pull/122>
  <https://github.com/agentnameservice/ans-spec/blob/main/registries/known-registries.json>
  <https://tl.ans.porkbun.com/checkpoint>
- **GoDaddy runs the production ANS registry, log and status service, by its own account since at least January
  2026; the August count missed it.** The project's Go SDK lists one production environment,
  `https://api.godaddy.com` for the registry and `https://transparency.ans.godaddy.com` for the log, beside GoDaddy's
  own test environment, and its built-in list of trusted log hosts holds only GoDaddy's two. The reference code calls
  GoDaddy's log "the production emit", and the certificate authorities in the spec repository's production bundle name
  GoDaddy as their organisation. The project itself runs no registry, log, status or test service: its maintainer
  index lists hosted test environments as "[none yet]", and taking on a hosted service the project depends on needs a
  steering-committee proposal. GoDaddy's engineering blog described "a production, cryptographically verifiable trust
  registry for AI agents" on 12 January 2026; on 2 April 2026 GoDaddy called GoDaddy ANS "the first public
  implementation of the open standard" as LegalZoom registered its first agent there; and its product page says
  "Agent Identity is GoDaddy's implementation of this open standard" (read from the 23 October 2026 archive copy, as
  the live page refused automated access).
  <https://github.com/agentnameservice/ans-sdk-go>
  <https://github.com/agentnameservice/ans/blob/main/internal/tl/handler/checkpoint.go>
  <https://github.com/agentnameservice/ans-spec/blob/main/pki/README.md>
  <https://github.com/agentnameservice/governance/blob/main/MAINTAINERS.md>
  <https://github.com/agentnameservice/governance/blob/main/GOVERNANCE.md>
  <https://www.godaddy.com/resources/news/building-the-agent-name-service-using-a-one-system-approach>
  <https://aboutus.godaddy.net/newsroom/news-releases/press-release-details/2026/GoDaddy-and-LegalZoom-Partner-to-Support-Open-Agentic-Web/default.aspx>
  <https://web.archive.org/web/20261023091126/https://www.godaddy.com/ans>
  - Measured on 12 November 2026. The log's checkpoint signed at 13:10:13 UTC covered 456,891 entries (log events,
    not agents), and both of its signatures were by the log's own key, with no outside witness
    (`curl -s https://transparency.ans.godaddy.com/v1/log/checkpoint`). One agent's status token was 398 bytes,
    status ACTIVE, valid for 3600 s, and its ES256 signature verified against the log's published key. To check it,
    with the Python packages `cbor2` and `cryptography` installed, run
    `python3 -c 'import base64,urllib.request as r,cbor2 as c;from cryptography.hazmat.primitives import hashes,serialization;from cryptography.hazmat.primitives.asymmetric import ec,utils;H="https://transparency.ans.godaddy.com/";t=r.urlopen(H+"v1/agents/4ad720a9-a1a5-4462-9832-372d8ebf5f21/status-token").read();p,_,m,g=c.loads(t).value;k=serialization.load_der_public_key(base64.b64decode(r.urlopen(H+"root-keys").read().split(b"+",2)[2])[1:]);k.verify(utils.encode_dss_signature(int.from_bytes(g[:32],"big"),int.from_bytes(g[32:],"big")),c.dumps(["Signature1",p,b"",m]),ec.ECDSA(hashes.SHA256()));d=c.loads(m);print(len(t),"bytes",d[2],d[4]-d[3],"s, signature ok")'`,
    which printed `398 bytes ACTIVE 3600 s, signature ok` (on 20 November 2026 it printed `489 bytes ACTIVE 3600 s,
    signature ok`: the token's size changes with its contents; see "Re-checked 20 November 2026"); with one byte of the token's payload changed, the same
    check fails with `InvalidSignature`. That agent's badge reads "Issued By: ra.godaddy.com", "Tier 3: Domain Validated (DV)" and
    "Verified Business: NOT PERFORMED"
    (`curl -s -H 'Accept: text/html' https://transparency.ans.godaddy.com/v1/agents/4ad720a9-a1a5-4462-9832-372d8ebf5f21`).
  - ANS-4 itself says "A federated deployment runs the RA and TL under different operators, eliminating collusion as
    a single-entity risk". Its other stated mitigations are signed checkpoints and tiles that anyone can check for
    consistency, and anchoring checkpoints to the Hedera Consensus Service, which "strengthens this further". The
    reference implementation does not ship that anchoring (ANS-4 §7), and whether the production log anchors its
    checkpoints was not established. In production one company runs both the RA and the TL.
  - **Relation to AINRA:** ANS shares two parts of AINRA's design, an append-only log and revocation status a verifier
    can check offline, and unlike AINRA it runs in production today: AINRA's root is pre-ceremony, and its network
    runs on a labelled test root. What differs is scope and operation. ANS covers agents registered in ANS, each under
    a domain name, and in production one company runs both the registry and the log that audits it.
- **The OWASP ANS paper and the Linux Foundation ANS are one lineage, not two projects.** The project says "ANS
  builds on Agent Name Service for Secure AI Agent Discovery, contributed as an IETF Internet-Draft": the OWASP GenAI
  Security Project paper of 14 May 2025 that the non-profit table lists twice. OWASP is one of the 11 supporting
  organisations, and in the release the CEO of DistributedApps.ai, which holds a steering-committee seat, says "I led
  the initial development of ANS". The designs differ. The 2025 design (the paper and its first IETF draft) encodes
  protocol, capability, provider and version in an ANSName, and already has a CA and a Registration Authority that
  revoke through CRL/OCSP. The Linux Foundation ANS keeps the RA, anchors each agent to one domain name
  (`ans://v{version}.{host}`), and adds the append-only log and short-lived status tokens, moving revocation from
  CRL/OCSP to the log. Two earlier statements here are corrected accordingly: the OWASP row's "separate", with the
  naming note at the end of this file, and the 26 October entry on ANS, whose "CRL/OCSP with a 300 s TTL" and "mock
  cryptography" come from the Cloud Security Alliance's 25 June 2026 review of the earlier OWASP-lineage design and
  of one individual's reference code, not of the Linux Foundation repository. <https://ansinfo.ai/about/>
  <https://genai.owasp.org/resource/agent-name-service-ans-for-secure-al-agent-discovery-v1-0/>
  <https://labs.cloudsecurityalliance.org/research/agentic-identity-ans-security-analysis-v1-0/>
- **Personal Agent Protocol ("Poppy").** Sierra announced it on 6 October 2026 as "an open standard Meta and Sierra
  are developing along with industry partners at Genesys, Instinct, Rocket, Shopify, Stripe, and Walmart". Draft 0.1
  followed on 9 October, 0.2 on 24 October, 0.3 on 4 November and 0.4 on 10 November, "as the 1.0 release
  candidate"; the current text, "Draft 1.0", is 0.4 with fixes, which "can include changes that aren't backward
  compatible". The partner page lists 43 entries (44 organisations if PayPal and Venmo count apart): 3 personal-agent
  makers, 21 companies and 19 technology providers. Sierra describes the design partners' part as feedback. A company
  publishes `/.well-known/poppy.json`. An agent's `client_id` "MUST be an HTTPS URL that returns its metadata
  document" (the OAuth Client ID Metadata Document draft), which points to the keys the agent signs with; a delegation
  to a request-signing key lasts at most 24 hours. The agent signs a Session JWT for its requests to the company's
  APIs and endpoints, naming a user ID that differs at each company and "contains no personal information". Account
  access is standard OAuth: the person signs in on the company's page, or with a link and code on any device; an
  extension that lets the agent sign in with the person's credentials is called transitional on the roadmap.
  Revocation stays with one company at a time: the agent revokes its own refresh token there (RFC 7009), the person
  can disconnect it in that company's settings, and the company can refuse a `client_id`. "A Company decides which
  Personal Agents it accepts, and how it approves them is outside this specification." A step that reaches every
  company is the operator removing a key from its key set, which takes effect as each company's cache of it expires
  (the guides give "at most a day" as an example bound), and "A delegation can't be withdrawn before it expires". The
  spec defines no offline check: verification starts by fetching the agent's metadata and keys over HTTPS, which
  companies may cache. It recommends a Web Bot Auth signature from the operator, for edge bot defences. No foundation
  or standards body is named as its home; the site names no authors (commit authors are visible in the repository
  history), and only collaborators can open pull requests. Sierra's 9 October post said "Over the next month we will
  host design workshops and publish a reference implementation"; none was listed on the protocol's site or in its
  GitHub organisation on 12 November 2026, and a search of Meta's newsroom that day found no post about the protocol.
  **Updated 20 November 2026:** version 1.0 was published and frozen on 14 November, and draft 1.1 began on
  17 November; the revocation text quoted above is in 1.0. The partner page lists 102 entries. No reference
  implementation is in the GitHub organisation, and no home body is named.
  <https://sierra.ai/blog/introducing-personal-agent-protocol> <https://sierra.ai/blog/poppy>
  <https://personalagentprotocol.org/docs/changelog> <https://personalagentprotocol.org/docs/path-to-1>
  <https://personalagentprotocol.org/docs/introduction> <https://personalagentprotocol.org/docs/1.0/spec>
  <https://personalagentprotocol.org/docs/1.0/guides> <https://about.fb.com/?s=Personal+Agent+Protocol>
- **Descope Envoy (4 November 2026)** builds on the Agentic Identity Hub (row above) and gives personal agents a
  delegated sign-in path beside a consumer site's own login. Its Personal Agent Protocol support covers discovery,
  "agent identification through Client ID Metadata Documents with no pre-registration required", DPoP-bound session
  tokens and all three Poppy sign-in types; scoped permissions (Rich Authorization Requests) and out-of-band approval
  (CIBA) are separate Envoy features. GoFundMe, You.com, GoodRx and Composio are named among several launch and design
  partners. Revocation stays with one site: "a company can revoke an agent’s access without signing the customer out".
  <https://www.descope.com/press-release/envoy>
- **Commercial "know your agent" launches.** None describes a revocation that anyone outside its own customers can
  check.
  - Shufti, Know Your Agent (London, 28 October 2026, "now available"). In one flow it checks the agent, that a person
    or business verified through Shufti authorised it, and that the action is inside the principal's mandate. "Each AI
    agent receives a unique time-bound credential that can be revoked"; "Every agent is assigned a trust score", and
    unfamiliar agents are assessed with behavioural biometrics. "Each business sets its own rules within Shufti KYA."
    The release names no standard or credential format, and no way for anyone outside Shufti's customers to check an
    agent. <https://shuftipro.com/press-release/shufti-launches-know-your-agent-to-verify-ai-agents/>
  - LexisNexis Risk Solutions, KYA intelligence (Atlanta, 5 November 2026). Agent detection and risk signals in its
    digital identity and fraud-prevention platform, because "most personal agents today do not self-declare as
    agents". Agent identity and authorisation are described as a foundation for later, "as agents, standards and use
    cases evolve". No credential, registry or revocation.
    <https://risk.lexisnexis.com/about-us/press-room/press-release/20261105-agentic-kya>
  - Zetrix AI Berhad with the China Academy of Information and Communications Technology (CAICT), a KYA service
    (Wuzhen, 5 November 2026; read on a press-wire copy of the company's own release, as zetrix.com refused automated
    access). The service "will assign each participating AI agent a verifiable digital identity", builds on W3C
    Verifiable Credentials and AvatarLabs' Agentic Wallet, and says "Permissions can be revoked" without naming a
    mechanism. A cross-border pilot is proposed, "subject to confirmation", with findings to go to standards bodies
    including ITU-T Study Group 17 through FG-TIDA. <https://kyodonewsprwire.jp/release/202611059562>
  - BioCatch AiRE, Agentic AI Risk Essentials (New York, 10 November 2026, "through existing customer integrations").
    It flags whether a person or an AI agent controls a banking session, from signals such as "synthetic inputs, the
    browser permission profile, agent infrastructure, and agent declaration". It infers; it issues no credential.
    <https://www.biocatch.com/press-release/biocatch-launches-agentic-ai-detection>
  - zerohash (10 November 2026) announced that it had acquired "an infrastructure stack covering agent
    authentication, permissioning, and machine-initiated financial transactions", with an IP portfolio, and set up an
    Applied AI team to build the agent identity layer: "Every agent credential resolves to a verified person or
    institution, and that principal sets what the agent may do, where, and up to what amount. Permissions are
    configurable by each partner and revocable at any time." Its 30 July 2026 Agentic Finance Suite release already
    says it "provides the Know Your Agent (KYA) screening". The 10 November release is linked from
    <https://zerohash.com/press>.
    <https://zerohash.com/press/zerohash-launches-agentic-finance-suite-to-power-ai-driven-money-movement>
- **US Office of the Comptroller of the Currency, Bulletin 2026-54, "Super Intelligence: Supervisory Framework"
  (4 November 2026).** An examiner resource on how banks use what it calls super intelligence, and nonbinding: it
  "does not establish supervisory expectations for banks". For agents a bank does not control, "Identity, provenance,
  delegation, authentication, monitoring, velocity limits, dispute handling, suspension, and revocation may be
  calibrated to the action requested" (printed page 8), and agent identities and credentials "may be governed in a
  manner comparable to privileged users" (page 9). It defines no mechanism, credential or shared revocation; each
  bank acts alone. <https://occ.gov/news-issuances/bulletins/2026/bulletin-2026-54.html>
  <https://occ.gov/news-issuances/news-releases/2026/nr-occ-2026-97a.pdf>
- **Chile, Senate bill Boletín 18.820-19 (entered 28 October 2026).** A private member's bill (moción) at its first
  constitutional stage, before the Committee on Future Challenges, Science, Technology and Innovation, with no
  urgency. It would amend Law 21.663, the cybersecurity framework law, so that private institutions in its scope that
  operate AI agents keep "una identidad digital verificable para cada agente" (a verifiable digital identity for each
  agent), linked to the operating institution; record each authorisation and its limits; keep delegated permissions
  inside the original grant; keep tamper-evident logs; and suspend or revoke access "sin demora indebida" (without
  undue delay), derived permissions included. Those that are operators of vital importance would also keep an
  up-to-date register of their agents with access to production systems (new Article 8, letter j). Revocation stays
  inside each institution: the bill names no format and no verifier, and allows equivalent technological solutions.
  It excludes
  the bodies named in Article 1, paragraphs 2 and 3, the Coordinador Eléctrico Nacional, and any legal person in whose
  capital the State takes part or whose administration it controls.
  <https://tramitacion.senado.cl/appsenado/templates/tramitacion/index.php?boletin_ini=18820-19>
  <https://tramitacion.senado.cl/appsenado/index.php?mo=tramitacion&ac=getDocto&iddocto=19502&tipodoc=mensaje_mocion>
- **IETF Web Bot Auth: the protocol draft is now a working-group document.** The working group adopted it as
  `draft-ietf-webbotauth-httpsig-protocol-00` on 1 September 2026, replacing the individual draft in the rows above,
  which had reached revision -02 on 18 August; revision -01 followed on 29 October 2026, by authors from Cloudflare
  and Google. Section 6.3: "This document defines no revocation." A key removed from the directory stops verifying at
  each verifier only on its next refresh, and "The protocol carries no channel back to verifiers, so an Agent cannot
  reach them sooner"; short signature lifetimes "are the only lever that acts faster". The rows above cite the
  key-compromise text as section 5.4 of the individual draft, and the companion registry draft at revision -03; the
  registry draft reached -04 on 27 October 2026. **Relation to AINRA:** `make link-e2e` (after `make live-up` and
  `make stage-up`) links the key a signature agent already signs with to its operator's passport and then revokes
  it; the signature-agent reader keeps accepting, and AINRA refuses.
  <https://www.ietf.org/archive/id/draft-ietf-webbotauth-httpsig-protocol-01.txt>
  <https://mailarchive.ietf.org/arch/browse/i-d-announce/?q=draft-ietf-webbotauth-httpsig-protocol>
- **IETF OAuth WG adopted Delegate SD-JWT.** `draft-ietf-oauth-delegate-sd-jwt-00` was posted as a working-group
  document on 30 October 2026 (dated 26 October), replacing an individual draft of 22 April 2026; its authors are
  from Google and SPRIND. It extends SD-JWT so a holder can delegate a credential presentation to a delegate holder,
  for example an AI agent proving to a merchant that it may buy for the user. Section 8.3 says traditional revocation
  "can be used" but is a practical challenge, since "an individual Holder can not easily distribute revocation
  information to Verifiers"; short expiry and constraining claims "limit this problem". It defines no registry and
  no revocation across parties. <https://www.ietf.org/archive/id/draft-ietf-oauth-delegate-sd-jwt-00.txt>
  <https://mailarchive.ietf.org/arch/browse/i-d-announce/?q=delegate-sd-jwt>
- **Individual Internet-Drafts, without IETF standing.** In the IETF's index of active drafts, 122 with "agent" in
  the name or title had a latest revision dated 28 October to 2 November 2026; 51 were first versions and none was a
  working-group draft (by name alone: 73, of which 32 were first versions). Counted in the index as generated at
  13:05 UTC on 12 November 2026, <https://www.ietf.org/id/1id-index.txt>, by matching "agent" in each entry's name
  and title and its latest revision date. The copy generated at 15:05 UTC gave the same counts, and in it 16 of the
  122 have identity, revocation, passport, credential, authentication or attestation in the name or title. The index
  changes daily, so a later count will differ. To count, run
  `curl -s https://www.ietf.org/id/1id-index.txt | python3 -c 'import re,sys;E=[m.groups() for c in re.split(r"\n\s*\n",sys.stdin.read()) if (m:=re.match(r"\"(.*)\",.*, (\d{4}-\d\d-\d\d), <(draft-.*)-(\d\d)\.txt>$"," ".join(c.split())))];A=[e for e in E if "2026-10-28"<=e[1]<="2026-11-02" and "agent" in (e[0]+" "+e[2]).lower()];N=[e for e in A if "agent" in e[2]];[print(len(x),sum(e[3]=="00" for e in x),sum(e[2].startswith("draft-ietf-") for e in x)) for x in (A,N)];print(sum(bool(re.search("identity|revocation|passport|credential|authentication|attestation",e[0]+" "+e[2],re.I)) for e in A))'`,
  which printed `122 51 0`, `73 32 0` and `16` for that copy. Five of the drafts that touch agent identity or
  revocation follow, as examples rather than the full set; each is found in that index by the words given in
  brackets.
  - Agent passports and delegation receipts (Redthread Security, 30 October 2026, intended Standards Track;
    "agent-passport"). A passport binds an agent's key to its accountable controller and a digest of its build;
    receipts record each step of delegation, and a chain can only narrow authority. Passports "SHOULD carry a status
    claim referencing a Token Status List", and issuers should log each passport and each revocation in an RFC 9162
    transparency log, though "This document does not require RPs to check log inclusion". A controller authorises the
    issuers that may vouch for its agents and can withdraw them; trust in a controller "is local policy".
    **Relation to AINRA:** AINRA registrars already serve their revocations in the Token Status List form this draft
    points to (`make tsl-check`).
  - The agent identity document (knownAs.dev, Authecity Systems LLC; revision -02, 31 October 2026, Informational;
    "agent-identity-document"). A JSON document at a well-known URI on a hostname assigned to one agent, described as
    "a practice in production at one provider". Its suspended state "is reversible by design"; there is no revoked
    state, and deleting an identity removes the document.
  - Secure telephone identity for agents (TransUnion, 2 November 2026, intended Standards Track; "stir-agentic"). It
    extends STIR call signing "to include agents acting on behalf of users and enterprises", and lets intent objects
    signed outside STIR, such as an OAuth token or a verifiable credential, be bound to a call's signed token. It does
    not mention revocation.
  - Agent revocation for OAuth (China Mobile, revision -01, 30 October 2026, intended Standards Track;
    "oauth-agent-revocation-01"). One new authorisation-server endpoint for batch revocation by agent ID, cascade to
    sub-agents, conditional revocation and audit trails. Revocation stays at the server that issued the tokens; no
    protocol for telling other parties is defined.
  - Signed agent metadata for Web Bot Auth (Google, 2 November 2026, intended Standards Track;
    "signed-agent-metadata"). When "a multi-tenant agent platform signs outbound requests with a shared key", a signed
    header can carry pseudonymous per-request metadata so verifiers can rate-limit below the platform. Attribution
    still stops at the platform, and it defines no revocation.
- **IETF DAWN working group (Discovery of Agents With Names), chartered on 22 October 2026** in the Internet Area,
  six days before this check's window and in no earlier section. It will specify how a client discovers the minimum
  public information about an AI agent or a catalogue, and "will consider DNS and mDNS". Out of scope: "Identity
  management of AI agents, tools, and skills", and trust evaluation beyond secure content exchange. Milestones run
  from June 2027 to January 2028. It operates nothing.
  <https://mailarchive.ietf.org/arch/msg/ietf-announce/-Ca-oT-OOUSkpM54y5mSAMa2Pk4/>
- **Checked again, no operating service found.** ITU-T FG-TIDA's first face-to-face meeting is scheduled for
  30 November – 1 December 2026 at UNESCO headquarters in Paris, after online preparatory meetings (the fifth on
  4 November); the second is scheduled for Geneva on 26–27 January 2027. NIST's NCCoE agent identity resource hub
  links a project page, which refused automated access, and no project description document. Its latest item is a
  27 October 2026 blog post, "Design Tenets for Agent Identity Management Systems", and it says the final deliverable
  will be an SP 1800 practice guide. The OpenID Foundation's nearest agent item is a threat model for cross-boundary AI
  agents, published on 12 October 2026; its news from 28 October to 12 November is not about agent identity. The
  AGNTCY Agent Directory Service, another Linux Foundation project cited in the ANS release, is directory software
  that can verify `ans://` claims against a log its operator chooses to trust; it registers no ANS agents and issues
  no status, its docs point to a catalogue hosted by Cisco and a community staging testbed, and no production instance
  run by the foundation was found. <https://www.itu.int/en/ITU-T/focusgroups/tida/Pages/default.aspx>
  <https://pages.nist.gov/nccoe-ai-identity/> <https://openid.net/news/>
  <https://dir.agntcy.org/latest/dir/dir-component-identity/>
- **Older items found while checking, not yet listed.**
  - Socure's Agent Intelligence product page (undated) says "Socure can evaluate both credentialed and uncredentialed
    agents, and Agent Trust Score is agnostic to agent type, operator, and presentation." It says nothing about
    revocation. <https://www.socure.com/products/agent-intelligence>
  - Proof's x401 specification is a draft, version 0.2.0; the page carries no date. It leaves revocation to each
    verifier, which "MUST evaluate issuer trust, status, revocation, and policy constraints independently of any
    Agent-side interpretation of the request". <https://x401.proof.com/spec/latest/>
- **Corrections to the August table.** It has 130 rows but 120 distinct links, and ten rows repeat an effort that
  another row already lists: the Agent2Agent project (two rows, two links); the OWASP ANS paper; the MCP
  authorization specification (once as a non-profit body, once as a vendor product); the Web Bot Auth registry draft
  (once as a standard, once as a product); the FIDO Alliance announcement; the NIST initiative; Agentic Fabriq;
  Cloudflare's signed agents; and Alter, three times. One shared link is not a repeat: the AWS page cited for two
  different efforts. The totals are kept as counted in August, so the table holds at most 120 distinct efforts, not
  130, and the non-profit table at most 9 distinct entries, not 11; a few more pairs may be one effort under two
  links, such as the two DNSid rows. Reproduce the first two figures from the repository root with
  `python3 -c 'r=[l for l in open("docs/LANDSCAPE.md") if l.startswith("| [")];print(len(r),len({l.split("](",1)[1].split(")",1)[0] for l in r}))'`,
  which prints `130 120`.

## Found on 13 November 2026 (not a sweep)

Three items an earlier pass missed, found when a search assistant was asked for "agent IDs" and named them. Each was
read at its own source on 13 November 2026. They are not in the counts above, and this was not a re-check of the
field: the last sweep is the one dated 12 November. One limit is stated per entry.

- **The Agent Transfer Protocol (AGTP) and its "canonical Agent-ID".** A protocol family by Chris Hood, described by
  its author as "being developed as an IETF Internet Draft". An agent's identifier is the hash of its signed
  "genesis document", which records its owner, the scope of authority it was issued, a governance zone and its keys,
  and is signed by "the issuing governance authority"; the article says "Change anything about that record, and the
  identifier changes." The identifier travels in an `Agent-ID` header on every request of a transport meant to carry
  agent traffic in place of HTTP. It is verified "against the governance platform's public key"; the article names no
  authority shared between platforms and does not say how an identifier is revoked. A companion "Merchant Genesis"
  gives the receiving side the same kind of identity. *First read from the author's article of 23 April 2026 only.*
  **Re-read from the Internet-Drafts on 15 November 2026** (`draft-hood-independent-agtp-10` and
  `draft-hood-agtp-identity-document-00`, both dated 30 October 2026), which correct the line above on revocation:
  the identity document has lifecycle states and a REVOKE method that retires an agent for good; an agent's status
  is a sub-resource read from the agent's own host; and "Servers SHOULD propagate REVOKE events to subscribing
  registries and Agent Name Service operators within 60 seconds". Whether a relying party trusts the key of the
  registrar that issued a document "is a deployment-policy concern (trust anchors, allowlists, or out-of-band
  attestation)", and a federation model for issuers is left to a later revision of the family's trust draft. The
  base draft also carries a notice that parts of it, the derivation of the identifier among them, may be covered by
  the author's pending patent applications, with a royalty-free licence offered under RFC 8179. *Two of the family's
  drafts were read, not all of them, and the identity draft names its final state "retired" in one section and
  "Revoked" in another.* **Relation:** the same instinct as a passport's log leaf — an identity that is the hash of
  its signed birth record. It differs in two places: each relying party keeps its own list of whom it trusts, where
  the Standard's first section asks for a root that different platforms share; and a revocation is read online from
  the agent's own host, where a passport's is one bit in a signed list a verifier can hold and check with no
  connection to the issuer.
  <https://chrishood.com/the-canonical-agent-id-the-most-important-number-an-agent-will-have/>
  <https://www.ietf.org/archive/id/draft-hood-agtp-identity-document-00.txt>
- **A third-party map: "Seven Lanes, 38 Players, One Question"** (the same author, 23 June 2026). It sorts 38
  products, protocols and bodies into enterprise identity, cloud and workload identity, developer auth, non-human
  identity security, decentralised identifiers, protocols, and governance bodies, and concludes that verifying an
  identifier "is rapidly becoming table stakes" while authority, delegation and conduct are open ground. AINRA is
  not on it. It is recorded here because maps like this are what search assistants repeat, and because its lanes are
  a fair cross-check of this file's own sections. *It is one author's list and names his own protocol among the
  protocols.* <https://chrishood.com/the-ai-agent-identity-landscape-seven-lanes-38-players-one-question/>
- **Alien Agent ID.** Part of Alien, a proof-of-human network on its own ledger with its own coin, labelled alpha;
  its site says it raised $7.1M. "Alien ID" is "anonymous proof of human uniqueness"; "Alien Agent ID" is headed
  "Identity layer for AI agents" and links an agent to one verified human: the agent registers with a command, the
  human scans a code in the Alien app, and a service checks incoming agent requests with the project's SDK. The page
  also offers verified commits on a code host. *The page read does not say how a link between a human and an agent
  is withdrawn, or whether a check works without reaching the network.* **Relation:** evidence that a particular
  human stands behind an agent is one fact about a principal. It is the kind of evidence a registrar's principal
  check takes in (see the personhood kit), not a registry of organisations' agents; an agent could carry both.
  <https://alien.org/agent-id>

## Re-checked 20 November 2026 (the weekly pass)

A re-read of the entries this file watches most closely, each at its own source on 20 November 2026. Not a sweep: the
counts above stay the August floor, and items not named here were not re-read.

- **Agent Name Service, measured again.** The production checkpoint at 11:21 UTC covered 461,395 entries; both of
  its signatures are by the log's own key, with no outside witness. The status token of the agent above is now 489
  bytes, ACTIVE, valid for 3600 s, and its signature verifies (the command above). The reference code still sets
  `DefaultStatusTokenTTL = 1 * time.Hour`. Two items opened since 12 November: ANS-1 §4.3 moves a registration to
  ACTIVE when DNS verifies and enqueues its log event "in the same transaction", with sealing after, while the
  project's site says the log "seals it before activation succeeds" (an open site pull request would align the site
  with the spec; a conforming verifier still checks the seal); and an open specification pull request adds a list of
  known registries that "is not an endorsement, it does not make a registry trusted, and no entry is a default". The
  operator's blog (18 November) describes a Trust Index over the log with five dimensions, three of them "declared but
  empty" in its first version, scoring left to each provider.
  <https://github.com/agentnameservice/ans-spec/blob/main/spec/ans-1-registration.md>
  <https://github.com/agentnameservice/ans-spec/pull/97> <https://github.com/agentnameservice/trust-index-spec>
- **Vouched KYA** (formerly "Agent Checkpoint", row above) is middleware for Express, Next.js and ASP.NET Core
  (`@kya-os/checkpoint-express` 1.14.0, 17 November 2026). Per request it detects bots and agents, checks RFC 9421
  Ed25519 signatures against published keys or a DID document and KYA-OS delegation proofs, optionally reads a
  reputation score, and applies a Cedar policy fetched from the vendor's dashboard (cached 300 s by default). A
  delegation is revoked in the vendor's dashboard or API; the documentation does not say how a self-hosted verifier
  learns of it, and only the last hop of a delegation chain is checked ("Chain walking is on the roadmap"). No
  transparency log is described. <https://kya.vouched.id/docs/enforce/middleware>
  <https://kya.vouched.id/docs/govern/delegations>
- **Skyfire KYAPay** presented six drafts to the IETF OAuth working group at IETF 127 (18 November 2026) and asked
  what adoption would need. The KYA token is a JWT naming the principal, the agent platform, the agent instance and
  how the information was validated; no slide mentions revocation or status. The slides list public deployments,
  as the vendor's own claim. <https://datatracker.ietf.org/meeting/127/materials/slides-127-oauth-sessa-kyapay-token-00.pdf>
- **Agent Identity Registry System** (`draft-drake-agent-identity-registry-06`, 16 November 2026, individual,
  Experimental), not in this file before: a Governance Authority, one production Registry Operator ("singular
  production namespace is an architectural invariant") and competing accredited Registrars, mapped by the draft to
  ICANN's roles; EPP to write and RDAP to read; a permanent `aid` URN; higher tiers anchored in hardware. The base
  identity and its record "are not revocable artifacts"; tokens expire, and de-accrediting a registrar ends its
  assertions. No transparency log was found in the text. <https://datatracker.ietf.org/doc/draft-drake-agent-identity-registry/>
- **TENON** (Affinidi and Terminal 3), announced on 19 November 2026 at the Singapore FinTech Festival: "a public
  network that verifies, governs, and secures the work of AI agents across organizations, starting with the financial
  services sector", with both companies as its first node operators. Every agent call passes through the network,
  which checks the agent's identity and authority "against trusted registries built on open standards", applies each
  organisation's policy, routes the call to a model and keeps "a private and immutable audit trail". Each agent has a
  `did:webvh` identifier; each organisation keeps its own trust registry, and whether an agent is still authorised is
  a live query to it (TRQP). Agent Gateway and Agent Stream are Apache-2.0. **Relation to AINRA:** the same
  cross-organisation question; TENON answers it inside the call path with live lookups, AINRA with a signed status a
  verifier checks offline and public, witnessed logs.
  <https://www.affinidi.com/newsroom/terminal-3-and-affinidi-partner-to-launch-tenon>
  <https://www.affinidi.com/solutions/cross-org-agent-trust> <https://www.tenonai.com/>
- **Citations moved forward.** `draft-ietf-webbotauth-httpsig-protocol-01` (29 October) keeps "It is not a
  revocation mechanism, and this document does not define any" and adds "This document defines no revocation" (§6.3).
  `draft-ietf-wimse-aims-01` (2 November) keeps short-lived credentials in place of revocation. The OAuth Token Status
  List (draft-21) is still in the RFC Editor queue, "In Progress (Second Edit)" since 18 November 2026: an RFC to be,
  not yet an RFC.

## Re-checked 27 November 2026 (the weekly pass)

A re-read at each party's own source on 27 November 2026, with items dated since the last pass. Not a sweep: the
counts above stay the August floor, and items not named here were not re-read. Of the 20 November entries, only the
Agent Name Service and the Token Status List were re-read.

- **Agent Name Service, measured again.** The production checkpoint at 16:04 UTC covered 464,751 entries; both of its
  signatures verify under the log's own key, with no outside witness. The list of known registries (an open pull
  request when read on 20 November) was merged on 21 November: it names one registry, GoDaddy, and says a listing
  "is not an endorsement, it does not make the registry trusted, and no entry is a default". The status token was
  not re-read.
  <https://transparency.ans.godaddy.com/v1/log/checkpoint>
  <https://github.com/agentnameservice/ans-spec/tree/main/registries>
- **OpenID Foundation, Agent Auth (AAuth) Working Group**, not in this file before. Announced on 24 November 2026, its
  charter "approved by the Specifications Council". The scope includes "Discovery and trust. Metadata, key discovery,
  and binding keys and metadata to entities" and "token expiry and revocation"; it names no registry of agents and no
  log. The first meeting, on 30 November, is to decide on the scope, an editor and six drafts. The first,
  `draft-hardt-oauth-aauth-protocol-11`, says of revocation endpoints: "A server without one honors a revoked token
  until its exp" (§11.12). <https://openid.net/announcing-the-agent-auth-aauth-working-group/>
  <https://openid.net/wg/aauth/> <https://github.com/openid/aauth/blob/main/charter.md>
- **Internet-Drafts on revocation and delegation, dated 20 to 26 November** (not RFCs; only the parts cited were read;
  each is on datatracker.ietf.org under its name). `draft-ietf-agentproto-usecases-requirements-00` is a working-group
  document ("WG Document") of the IETF agentproto group: "The protocol is required to support signaling that a
  presented credential has been revoked or is otherwise invalid" (CMN-9). Individual drafts:
  `draft-cea-list-vaultys-oauth-agent-deleg-reqs-gaps-00`, "Current specifications do not define cascading revocation"
  (§3.3); `draft-mcguinness-oauth-actor-profile-02`, "Token revocation ([RFC7009]) does not by itself revoke a
  delegation relationship" (§13.11) (**corrected 26 December 2026:** no longer an individual draft; since 18 December
  it is `draft-ietf-oauth-actor-profile-00`, a document of the IETF's OAuth working group, with the same sentence in
  the same section); `draft-chen-oauth-agent-intent-token-02`, "Authorization Servers SHOULD support
  [RFC7009] Token Revocation for Intent Tokens and publish revocation state via OAuth Status Lists
  [I-D.ietf-oauth-status-list] when external PDPs are deployed" (§5.5);
  `draft-uppalapati-wimse-pq-agent-identity-02`, a "Publicly witnessed hash commitment" toward which "Witness
  cosignatures under classical algorithms do not count".
- **Okta, Auth for Personal Agents** (press release, 23 November 2026), "a new solution from Auth0" for the Personal
  Agent Protocol: consumers have "the ability to easily revoke that access at any time". It is a beta ("the Auth for
  Personal Agents Beta Program"); the release names no general-availability date, key type or status mechanism.
  <https://www.okta.com/newsroom/press-releases/okta-introduces-auth-for-personal-agents-to-secure-agentic-commerce-transactions/>
- **ARIA** (aria.bar, "Agent Registry for Identity & Authorization"; not the UK research agency above), not in this
  file before. Credentials at four levels, with revocation in a W3C Bitstring Status List "valid 24 hours and
  re-signed hourly". Steward: TrustLayer Foundation A.C. (TLF), "Constituted March 20, 2026 as a Mexican Asociación
  Civil"; a separate company operates the registry. Its own pages say today: the running issuer "is a demonstration:
  its credentials are not a production guarantee"; "TLF root distribution" is "[PLANNED]"; the Technical Steering
  Committee is "COMING Q4 2026"; "Internet-Draft in preparation for the WIMSE Working Group. Nothing submitted yet."
  Its public routes are read-only ("there is no write endpoint on this host"). A "Trust Ledger" is "modeled on
  Certificate Transparency (RFC 9162)"; no route for it and no witness were found on the pages read.
  <https://aria.bar/developers> <https://aria.bar/governance> <https://aria.bar/spec>
- **UK Financial Conduct Authority (FCA), "Our approach to Agentic AI"** ("Last updated: 24/11/2026"), not in this
  file before. When customers use AI agents to deal with them, regulated firms should consider "how you establish that
  you are dealing with an agent, what consents are in place, what an AI agent is allowed to do". The page names no
  standard, registry or method for this. <https://www.fca.org.uk/firms/innovation/ai-approach/agentic-ai>
- **Trulioo, Know Your Agent (KYA)**, not in this file before. Its index of its own agents (`"updated": "2026-11-23"`)
  lists five and states: "Witnessing is self-cosigned, without independent witness quorum or split-view detection."
  The agents' cards and the issuer's key set were not opened. <https://agents.trulioo.com/.well-known/agents.json>
- **Citation, unchanged.** The OAuth Token Status List (draft-21) is still in the RFC Editor queue, "In Progress
  (Second Edit)" since 18 November 2026: an RFC to be, not yet an RFC.

## Re-checked 4 December 2026 (the weekly pass)

A re-read at each party's own source on 4 December 2026, with items dated since the last pass. Not a sweep: the
counts above stay the August floor, and items not named here were not re-read. Of the 27 November entries, the
Agent Name Service, the OpenID working group, Trulioo's index and the Token Status List were re-read.

- **Internet-Drafts on agent identity, searched by name: what this file had not read.** The 12 November section
  counted drafts in the IETF index by "agent" in the name or title, but only those whose latest revision was dated
  28 October to 2 November 2026; the passes of 20 and 27 November made no search by name. On 4 December a search of
  the datatracker for names containing `agent-id` returned 28 Internet-Drafts (and two slide decks). This file
  already described four of them: three by their full names, and the agent identity document in the 12 November
  section by its name words. Two more are described below, from the parts quoted. The other 22 were not read on
  this pass and are not described here. All 28 are individual drafts, not working-group documents and not RFCs.
  <https://datatracker.ietf.org/api/v1/doc/document/?name__contains=agent-id&format=json&limit=60>
  - `draft-sharif-agent-identity-framework-01` (26 August 2026; -00 is dated 6 April 2026), one author,
    Informational: "An agent passport is designed to be verified offline by any party holding the issuing
    authority's public key." and "This document does not mandate a single issuing authority model." It "does not
    define a wire protocol".
    <https://datatracker.ietf.org/doc/draft-sharif-agent-identity-framework/>
  - `draft-ayoub-agis-agent-identity-system-00` (29 June 2026), one author, Informational: a DNS-backed profile
    with "status and revocation documents"; among its goals, "Support deterministic offline verification." and
    "Avoid requiring a global AgIS root authority."
    <https://datatracker.ietf.org/doc/draft-ayoub-agis-agent-identity-system/>
- **Agent passports and delegation receipts, re-read at its second version.** The 12 November section describes
  version -00 of this draft. `draft-le-agent-passport-01` is dated 23 November 2026 (one author, intended Standards
  Track; it is not one of the 28, its name has `agent-passport`). Unchanged: "An Agent Passport binds an agent's
  public key to its accountable controller and to a digest of its build." Its list of changes since -00 says a
  relying party that cannot obtain a valid status list "now treats the token as revoked by default"; the text is
  that such a party, holding no cached copy within its time-to-live, "MUST treat the token as revoked" (§7).
  Issuers "SHOULD append each passport they issue, and each revocation" to a public log, and "This document does
  not require RPs to check log inclusion" (§8). Each issuer publishes its own keys; the draft names no shared
  root, and the word "witness" does not occur in it.
  <https://datatracker.ietf.org/doc/draft-le-agent-passport/>
- **Agent Name Service, measured again.** The production checkpoint read at 13:54 UTC covered 468,297 entries (its
  signed statement is stamped 13:50:37 UTC); both of its signatures verify under the log's own key, with no outside
  witness. The list of registries and the status token were not re-read.
  <https://transparency.ans.godaddy.com/v1/log/checkpoint>
- **OpenID Foundation, Agent Auth (AAuth) Working Group: its first decisions.** The minutes of the 30 November
  meeting were posted on 3 December: "Dick will serve as initial chair and editor. Selection of additional co-chairs
  was deferred." "The proposed WG scope was adopted." "All the proposed drafts were adopted." (six; the list is in
  the meeting record). Agent registration and discovery were raised and "left for further discussion". The words
  "revoke" and "revocation" do not occur in the meeting record.
  <https://lists.openid.net/pipermail/openid-specs-aauth/2026-December/000026.html>
  <https://github.com/openid/aauth/blob/main/meetings/2026-11-30/README.md>
- **OpenAI, HTTP Message Signatures directory, measured** (the party has a row above; the directory's contents
  were not in this file before). Read at 13:54 UTC it listed three Ed25519 keys with `signature_agent`
  "https://chatgpt.com": one valid from 1 January 2025 whose `exp` was seven days after the moment of reading; one
  valid from 30 November to 9 December 2026; one valid from 4 December to 13 December 2026. The file has no field
  that marks a key as withdrawn, and no date of its own.
  <https://chatgpt.com/.well-known/http-message-signatures-directory>
- **Microsoft, Entra Agent ID lifecycle policies** (the monthly "What's new" post, dated 3 December 2026):
  "Microsoft Entra Agent ID lifecycle policies, introduced in public preview last month, are now generally
  available. Set rules for sponsor reconfirmation, minimum sponsor counts and inactivity, so agent identities that
  no longer have a clear owner or purpose are flagged to their sponsors and can be disabled or deleted
  automatically." The post describes administration inside a tenant; it does not describe a way for another
  organization to check that an agent was disabled.
  <https://techcommunity.microsoft.com/blog/microsoft-entra-blog/whats-new-in-microsoft-entra-december-2026/4556459>
- **Trulioo, Know Your Agent (KYA).** The index (`"updated": "2026-11-30"`) lists five agents and still states:
  "Witnessing is self-cosigned, without independent witness quorum or split-view detection."
  <https://agents.trulioo.com/.well-known/agents.json>
- **Citation, changed.** The OAuth Token Status List (draft-21) is still in the RFC Editor queue. Its history
  shows, on 2 December 2026, "RPC status changed to blocked: Final Approval Pending from In Progress (Second
  Edit)". It is an RFC to be, not yet an RFC.
  <https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/history/>

## Re-checked 11 December 2026 (the weekly pass)

A re-read at each party's own source on 11 December 2026, between 11:50 and 12:30 UTC, with items dated since the
last pass. Not a sweep: the counts above stay the August floor, and items not named here were not re-read. Of the
4 December entries, the agent passport draft, the Agent Name Service and the Token Status List were re-read.

- **A delegation profile that fails closed when its status is too old.**
  `draft-ezell-wimse-delegation-interop-profile-00` (11 December 2026, one author, Informational, an individual draft).
  Verifiers caching revocation status "MUST enforce a configured max_status_age. If cached status metadata is older than
  max_status_age and cannot be refreshed from the status endpoint, the verifier MUST treat the grant's revocation state
  as indeterminate and fail closed with an availability error (503)." Status "MUST cover every revocable token in the
  chain"; "Revocation of any ancestor invalidates all descendants." Its root signer is a trusted issuer "explicitly
  configured by local policy to sign root delegation grants"; the draft names no shared root.
  <https://datatracker.ietf.org/doc/draft-ezell-wimse-delegation-interop-profile/>
- **A signed receipt for a revocation request.** `draft-garg-oauth-revocation-acknowledgement-00` (10 December 2026,
  one author, Informational): "A party that asks an OAuth authorization server to revoke a token receives a bare
  status code. It holds nothing it can later show to a third party to establish that it asked, or when." The
  acknowledgement it asks for "attests only that a revocation request naming a given token was received at a given
  time. It does not attest that the token was valid or that revocation has taken effect."
  <https://datatracker.ietf.org/doc/draft-garg-oauth-revocation-acknowledgement/>
- **An agent identity SDK that accepted expired delegations.** GitHub advisory GHSA-m735-6r63-9h7q (severity high;
  added to GitHub's database 11 December 2026, to the NVD 9 December): "OpenA2A AIM: Delegation verification does
  not enforce the signed expiry window (expired delegations verify as valid)", in `@opena2a/aim-sdk` from 1.0.0
  below 1.0.3, fixed in 1.0.3. The same name is on an Internet-Draft, `draft-fane-opena2a-aip-04` (6 October 2026,
  one author, intended Standards Track), "an open standard for creating, managing, and verifying" agent identities,
  whose "Registry / Root Authority" is "A trust authority that issues ATX credentials, maintains a transparency log
  [RFC9162]". Whether the SDK in the advisory implements the draft was not checked.
  <https://github.com/advisories/GHSA-m735-6r63-9h7q>
  <https://datatracker.ietf.org/doc/draft-fane-opena2a-aip/>
- **Agent passports and delegation receipts, at its fourth version.** `draft-le-agent-passport-03` is dated
  5 December 2026 (the 4 December pass read -01). Since -01, a fixed per-relying-party limit became a "budget line"
  that "can now be shared by any number of RPs ... without a running total held anywhere" (Appendix C.2). Unchanged:
  a party with no valid status list "MUST treat the token as revoked"; issuers "SHOULD append each passport they
  issue, and each revocation" to a public log, and "This document does not require RPs to check log inclusion". The
  word "witness" still does not occur in it.
  <https://datatracker.ietf.org/doc/draft-le-agent-passport/>
- **A third Internet-Draft that defines an "agent passport".** `draft-pidlisnyi-aps-05` (8 December 2026, one author,
  Informational), the Agent Passport System, which has a row above as a repository: "An APS Agent Passport is a
  self-signed cryptographic identity record." Only its front matter and its §3.1 were read.
  <https://datatracker.ietf.org/doc/draft-pidlisnyi-aps/>
- **DigiCert, AI Agent Passport** (the product page; the entry under "Revocation and attribution" is its launch of 15
  September). The page, which carries no date: "Register agents in a private or public registry, capturing metadata for
  identity, policy, and control."; "Publish select agents to DigiCert's public agent registry"; "Bind agent identity,
  metadata, policies, capabilities, and authorized human ownership to the AI Agent Passport—a cryptographically
  verifiable trust artifact."; "Set criteria for automatic passport revocation based on agent actions, connections, and
  trust conditions". The page does not say how a party outside the customer checks that a passport was revoked.
  <https://www.digicert.com/ai-trust-manager/agent-trust>
- **Agent Name Service: its log's signatures, asked about by an outsider.** Issue #124 on the specification
  repository, "ANS-4: algorithm agility for TL signatures (post-quantum)", opened 8 December by an outside account
  and assigned to an operator account the same day, no comments when read: "Every TL signature (checkpoints,
  receipts, event attestations, status tokens) and the DPoP proof is fixed to ES256, and I found no way in the spec
  to introduce another algorithm." The production checkpoint read at about 11:53 UTC covered 471,898 entries
  (468,297 on 4 December), with two ES256 signatures; they were not verified on this pass.
  <https://github.com/agentnameservice/ans-spec/issues/124>
  <https://transparency.ans.godaddy.com/v1/log/checkpoint>
- **Citation, unchanged.** The OAuth Token Status List is still draft-21 (dated 3 December 2026) and not yet an RFC.
  <https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/>

## Re-checked 31 December 2026 (two citations)

Not a weekly pass: only the two documents below were read again, each at its own source.

- **Citation, changed: the Token Status List is a standard.** RFC 10100, "Token Status List (TSL)", came out on 30
  December 2026 as a Proposed Standard. We compared it with draft-21, which this project has cited, and with draft-22 of
  15 December. The field names, the media types, the status values, the examples and the test vectors are the same. One
  rule reads softer: in the drafts a token whose index lies outside the list "MUST be rejected"; in the RFC the index
  "MUST be within the bounds" and, if a check fails, the token "SHOULD be rejected" (§8.3). Our verifiers go on refusing
  it. We gave the RFC's six lists (§4.1, §4.2 and Appendix C) to the Rust core as it stands for the next release, to the
  TypeScript SDK and to the Python package, and each entry the RFC names came out with its value. Our packages read
  single bits: for the lists of 2, 4 and 8 bits the test put the values together from them. That tests how a list is
  unpacked and in which order its bits stand, and no more. Our verifiers read our own signed form of the list and not
  the RFC's Status List Token, and a passport uses one bit per entry. <https://www.rfc-editor.org/info/rfc10100>
- **DNSid, version -02** (`draft-ihsanullah-dnsid-02`, 23 December 2026, two authors, valid to 26 June 2027), in place
  of -01. The design is the same. New is a limit it states: how a DNS record carries a post-quantum signature "is left
  to a future revision". Unchanged: "DNSid does not enforce revocation", and whether a verifier compares the status with
  the log or a witness is up to its own policy. <https://datatracker.ietf.org/doc/draft-ihsanullah-dnsid/>

## Added 31 December 2026

**The company identifier LEI.** This list left out the closest working example until now, although
`docs/GOVERNANCE-PATH.md` describes it.

| Name | What it is | What it does not do |
|---|---|---|
| [Global Legal Entity Identifier Foundation (GLEIF), the verifiable LEI](https://www.gleif.org/en/organizational-identity/introducing-the-verifiable-lei-vlei) | A non-profit foundation in Basel. It runs the root for the LEI, a company identifier, and since the vLEI also for digital credentials of companies and of the people who act for them. It qualifies the issuers, who follow one rulebook, and the rulebook says that these credentials must be revocable. It calls itself the "root of trust". | It issues nothing for AI agents today. Its paper "Agentic AI in Payments" (2026) describes an Agent Mandate Credential. In [its own words](https://www.gleif.org/en/lei-solutions/featuring-the-lei/artificial-intelligence-ai-meets-lei) that "remains a proposal for further research and testing" and "is not currently a credential issued within the vLEI ecosystem". |

So the count of zero holds for AI agents. It would be wrong without those words, and the site's comparison page left
them out until 1 January 2027.

- **WIMSE, corrected.** The site said that agent identity on WIMSE has "no revocation". The working group's draft on
  agents, `draft-ietf-wimse-aims-01` of 2 November 2026, says that where a change must take effect before expiry "the
  issuer signals the status change", so that credentials derived from it "are revoked or cease to be accepted as well".
  It requires no particular way to send that signal, and a relying party MAY subscribe to one.
  <https://www.ietf.org/archive/id/draft-ietf-wimse-aims-01.txt>
- **Signature agents, compared fairly.** A withdrawn key works until the verifier fetches the directory again. A
  switched-off AINRA passport works until the next status list arrives. The difference is the limit: the examples in the
  directory draft carry `Cache-Control: max-age=86400`, a day, and our verifiers refuse after five minutes by default.
  <https://datatracker.ietf.org/doc/html/draft-meunier-http-message-signatures-directory>

## Corrections applied before publishing

An adversarial pass re-checked every claim against primary sources. Claims that did not survive were removed, not
softened. These are kept on the record because publishing the corrections is the only thing that makes the
surviving rows worth anything:

- A capability was listed for one gateway that appears **only on its roadmap**, not in its shipped docs. Removed.
- An integration was listed as available when the vendor's own docs label it **beta**. Labelled, or dropped.
- A CLI command was quoted that could not be found in any primary source. The substance held; the command did not. Dropped.
- A compatibility list named the wrong products. Corrected against the vendor's own docs.
- Several widely repeated market statistics could not be traced to a primary source. They are **not** published here,
  on the site, or anywhere else we control.

## Naming collisions worth knowing about

There is no naming authority for any of this, and it shows. "Agent Passport" is claimed by several unrelated
parties at once; "Know Your Agent" is in use by numerous unrelated parties. Three Internet-Drafts by
unrelated authors define an "agent passport" as well (see "Re-checked 4 December 2026" and "Re-checked 11 December
2026"), and one certificate authority names a product "AI Agent Passport". "Agent Name Service" is not a collision,
as this file once said: the 2025 OWASP paper and the 2026 Linux Foundation project are one lineage, the second
building on the first (corrected 12 November 2026). Names in this file refer to the linked artifact and nothing else.
