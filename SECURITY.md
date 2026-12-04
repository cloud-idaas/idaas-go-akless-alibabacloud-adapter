# Security Policy

This adapter obtains Alibaba Cloud STS temporary credentials via the IDaaS PAM
Developer API. Security is a top priority. This document describes how to
responsibly report vulnerabilities and what to expect.

## Supported versions

Only the latest minor release line receives security fixes. The project is
currently in **0.1.x beta**; breaking changes may occur before 1.0 GA.

| Version | Supported          |
| ------- | ------------------ |
| 0.1.x   | ✅ latest beta line |
| < 0.1.0 | ❌ not supported   |

## Reporting a vulnerability

**Do not open a public GitHub issue** for a suspected security vulnerability.

Please report privately via
[GitHub Security Advisory → "Report a vulnerability"](https://github.com/cloud-idaas/idaas-go-akless-alibabacloud-adapter/security/advisories/new).

Include in your report:

- A description of the issue and its potential impact.
- The version / commit you tested against.
- A minimal reproduction. **Do not include real credentials** (AccessKeyId,
  AccessKeySecret, SecurityToken, OIDC tokens, or client secrets). Redact them
  or use synthetic values.
- Whether the issue affects the Java/Python sibling adapters (this helps us
  coordinate a cross-language fix).

## Response timeline

We will acknowledge receipt within **3 business days** and aim to provide an
initial assessment within **7 business days**. A fix or mitigation will be
released as soon as practicable, coordinated with public disclosure after the
fix is available.

## Scope

Keep native cloud SDK credential objects, adapter credential fields and getter values out of logs and serialized diagnostics.

In scope:

- Leakage of credentials (AccessKeyId / AccessKeySecret / SecurityToken / OIDC
  token / client secret) through error messages, logs, or the credential
  `String()` representation.
- Authentication or authorization bypass in the PAM credential refresh chain.
- Token-lifetime / cache-staleness defects that could serve an expired or
  stale credential to downstream Alibaba Cloud SDKs.
- URL / header injection in the PAM request construction.
- Path-traversal or injection via `idaasInstanceId` interpolation.

Out of scope:

- Vulnerabilities in upstream dependencies — report them upstream
  (`idaas-go-core-sdk`, `aliyun-oss-go-sdk`, `aliyun-log-go-sdk`,
  `credentials-go`, `alibabacloud-oss-go-sdk-v2`). You may open an issue here so
  we can track and pin a fixed version.
- Findings from running the adapter against an IDaaS instance you do not own
  without authorization.

## Dependency compatibility

The SLS dependency baseline is `aliyun-log-go-sdk v0.1.69`, which supports the
credentials-provider interface without introducing `klauspost/compress`.
This removes GO-2026-6865 from the adapter's default dependency graph while
retaining Go 1.22 compatibility.

Consumers selecting a newer SLS SDK may reintroduce the affected compression
dependency. Run `govulncheck ./...` in the consuming application after dependency
changes; the adapter's dependency baseline does not constrain higher versions
selected by other modules.

## Safe disclosure

We are committed to acknowledging reporters. If you would like to be credited
in the release notes, include a name/handle in your report; we will credit you
unless you ask to remain anonymous.

Reporting in good faith is appreciated and will not result in legal action.
