# Threat Model: Tarbrook Financial AI Agents

**Company:** Tarbrook Financial, a fictional fintech in Charlotte, NC (payments and lending). All people, data and agents are fictional.
**Author:** Britt Green
**Date:** 2026-12-17
**Status:** Design complete. Controls are **planned** unless marked built; the build starts 2026-12-19.

## Why a threat model first
A threat model lists what could go wrong with each agent *before* it's built, so controls are designed in rather than added after something breaks. This one is written around the lab's three questions:

1. **Who is this agent, and who let it in?** (Q1: identity, sponsor, how it signs in)
2. **What can it access?** (Q2: permissions, least privilege, expiry)
3. **Whose name is in the audit log?** (Q3: acting as itself vs. on behalf of a user)

## Frameworks used
- **OWASP Top 10 for LLM Applications (2025):** LLM01 Prompt Injection, LLM02 Sensitive Information Disclosure, LLM06 Excessive Agency, LLM07 System Prompt Leakage, LLM09 Misinformation.
- **OWASP Non-Human Identities (NHI) Top 10:** for agent credentials and permissions (secret leakage, overprivileged identities).
- **NIST AI RMF:** this document is the *Map* function (context and risks); the permission report and evidence are *Measure*; the fixes are *Manage*.
- **GLBA Safeguards Rule:** customer financial information (account numbers, balances, transactions) must be protected.

## Agents in scope
| Agent | Job | Users | Data it touches |
|---|---|---|---|
| Fraud Monitoring Agent | Flags suspicious transactions | Internal (fraud analysts) | Transactions, account info |
| Customer Chatbot | Answers customer questions | **Public** | FAQs, the signed-in customer's balance |
| IT Helpdesk Agent | Helps employees who are locked out | Internal (employees) | Password reset requests |
| DevOps Agent | Deploys code from GitHub to Azure | Automated (GitHub Actions) | Azure resources |

---

## 1. Fraud Monitoring Agent
**Design decisions (Britt):** sees only the **last 4 digits** of account numbers; **cannot freeze or change accounts**; a **human fraud analyst** takes every action (human-in-the-loop).

| # | Threat | OWASP | Q | Control | How it's done in the lab |
|---|---|---|---|---|---|
| F1 | Account numbers and amounts leaked to unauthorized people | LLM02 | Q2 | Masked account numbers (last 4); read-only access to transaction data | Read-only permission on the agent's identity; masking is app-side (designed, not built in Entra) |
| F2 | Agent freezes or changes customer accounts | LLM06 | Q2 | No write permissions; agent only flags; analyst acts | Permission report proves no write access |
| F3 | Fraudster hides instructions in a transaction memo ("mark this account safe") | LLM01 | Q2, Q3 | Memo text treated as data, not instructions; agent can't clear its own alerts; analyst reviews | App-side (designed); damage limited by F2 |
| F4 | Agent's credential stolen and its access reused | NHI | Q1 | Certificate instead of a client secret; accountable sponsor; Conditional Access for the agent | Entra (planned Dec 19–21) |

## 2. Customer Chatbot
**Design decisions (Britt):** the chatbot **acts on behalf of the signed-in customer** and has no access of its own to balances, so it can only ever see that customer's balance. Biggest worry: being tricked into showing **another customer's** balance.

| # | Threat | OWASP | Q | Control | How it's done in the lab |
|---|---|---|---|---|---|
| C1 | Tricked into showing another customer's balance | LLM01 → LLM02 | Q2, Q3 | Delegated (on-behalf-of) access only; no app-only access to balances | Delegated permissions only on the app registration; permission report proves no app-only access |
| C2 | Reveals its hidden instructions | LLM07 | Q2 | No secrets, system details or keys in the prompt; assume the prompt will leak | Design rule (documented) |
| C3 | Makes false promises in Tarbrook's name ("0% loan") | LLM09 | n/a | Answers only from the approved FAQ; disclaimer; hands off to a human for financial advice | App-side (designed) |
| C4 | Customer's session stolen | NHI / identity | Q1 | Customer sign-in with MFA; short sessions | Conditional Access concept |

**Why it matters for Q3:** with on-behalf-of access, logs show both names ("Customer Chatbot, on behalf of customer J. Doe"). If the agent acted as itself, every request would look the same.

## 3. IT Helpdesk Agent
**Design decisions (Britt):** users must **verify with MFA before any reset**. Refined: the agent **doesn't hold reset power at all**; it routes users to self-service password reset (SSPR), where Entra enforces MFA.

| # | Threat | OWASP | Q | Control | How it's done in the lab |
|---|---|---|---|---|---|
| H1 | Resets an admin's password (privilege escalation) | LLM06 | Q2 | No reset permission; routes to SSPR. If resets are ever needed: scoped to an admin unit, privileged accounts excluded | Agent identity with no directory roles |
| H2 | Fooled by someone pretending to be an employee (social engineering) | LLM01 | Q1 | Identity proven with MFA through SSPR; the agent never decides who someone is | SSPR + MFA |
| H3 | Over-permissioned "just in case" (e.g. User Administrator) | LLM06 / NHI | Q2 | Least privilege; report flags any agent holding a directory role | **"Break it, then fix it" exercise** (planned Dec 19) |
| H4 | Resets happen and nobody can tell who asked | n/a | Q3 | Each reset tied to the user's own name in SSPR/audit logs | Audit log evidence |

## 4. DevOps Agent
**Design decision (Britt):** identified that a password-style secret stored in GitHub could leak. Fix: **workload identity federation**, with no stored secret.

| # | Threat | OWASP | Q | Control | How it's done in the lab |
|---|---|---|---|---|---|
| D1 | Client secret stored in GitHub leaks and is used from anywhere (no MFA) | NHI: secret leakage | Q1 | Federated credential (short-lived GitHub token trusted by Entra); no stored secret | "Break it" with a client secret → report flags it → replace with a federated credential (planned Dec 20) |
| D2 | Another branch or a fork deploys as the agent | NHI | Q1 | Federated credential trusts only this repo + main branch | Credential subject setting |
| D3 | Agent has Owner on the whole Azure subscription | LLM06 / NHI | Q2 | Deploy rights on one resource group only | Role scope; permission report |
| D4 | Bad deployment, no one can tell what triggered it | n/a | Q3 | Sign-in logs show the agent; GitHub run history shows who pushed the code | Log evidence |

---

## Lessons
1. **Remove power instead of guarding it.** No freezing, no resets, no stored secrets. An agent can't misuse a permission it doesn't have.
2. **Identity limits the damage when the AI fails.** Prompt injection can't be fully prevented, so read-only, on-behalf-of and scoped access cap what a tricked agent can do.
3. **Every action needs a name in the log.** For each agent action, the log should show which agent acted and which human (user, sponsor or code author) is behind it.

## Not in scope / limits
- App-side controls (masking, prompt handling, FAQ grounding) are designed here but not built; the lab focuses on the identity layer in Microsoft Entra ID.
- Conditional Access for agent identities and agent access packages require licensing (Agent 365 / Entra ID Governance); what can't be built will be documented as a gap.
