# AI Identity & Security Lab

**Status: work in progress (started December 2026).** Only finished work is described as built.

A hands-on lab securing AI agent identities in Microsoft Entra ID for **Tarbrook Financial**, a fictional fintech in Charlotte, NC. All people, data and agents are fictional.

## The three questions
Every AI agent in this lab has to answer:

1. **Who is this agent, and who let it in?** Its identity, its accountable human sponsor, and how it signs in (secret, certificate or federated credential).
2. **What can it access?** Permissions, least privilege, Conditional Access and expiration.
3. **Whose name is in the audit log?** Whether the agent acted as itself or on behalf of a user, and whether every action can be traced.

## Planned agents
| Agent | Job | Main risk to test |
|---|---|---|
| IT Helpdesk Agent | Password-reset triage | Too much directory access |
| Fraud Monitoring Agent | Reads transaction data | Sensitive data exposure |
| DevOps Agent | Deploys from GitHub | Leaked secrets (fixed with a federated credential) |
| Customer Chatbot | Public-facing | Prompt injection |

## Approach
Break it, then fix it: build an over-permissioned agent, detect the problem with a report, fix it, and keep the evidence.

## Frameworks
OWASP Top 10 for LLM Applications, NIST AI RMF, NIST CSF 2.0, GLBA Safeguards Rule, PCI DSS (concepts).

## Repo layout
```
threat-model/   Threat model for Tarbrook's agents
agents/         One-page Agent Identity Card per agent
scripts/        Read-only reports and setup scripts
evidence/       Redacted evidence (unredacted copies are never committed)
compliance/     Control mapping and gaps
```

## Related
- [Prairie Creek ISD IAM Lab](https://github.com/greebrit32-lgtm/prairie-creek-iam): Entra ID Conditional Access, access reviews, PIM and NIST SP 800-171 evidence.

Built by Britt Green.
