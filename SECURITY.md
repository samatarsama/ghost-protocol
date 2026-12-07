# Security Policy

## Reporting a vulnerability in Ghost Protocol itself

If you find a security issue in the Ghost Protocol codebase (not in a target
you are testing with it), please report it privately rather than opening a
public issue.

Preferred channels:
- GitHub's private vulnerability reporting: open a draft advisory in this
  repository under the Security tab.
- Email: replace with your own contact before publishing.

Please include:
- A clear description of the issue
- Steps to reproduce
- The version / commit affected
- The impact you see

I will acknowledge receipt within a reasonable timeframe and work with you on
a coordinated disclosure.

## Scope of this policy

This policy covers vulnerabilities in Ghost Protocol's own code: the backend,
the frontend, the scanners, the MCP server, the AI runner. It does NOT cover
issues in the targets you test with the tool.

## Out of scope

- Reports that Ghost Protocol can be misused against unauthorized targets.
  Scope enforcement is a defense-in-depth feature, not an access control for
  the operator's own machine. The operator is responsible for staying within
  their authorization.
- Reports that depend on an operator already disabling the scope bypass or
  removing safety checks from the code.
- Theoretical issues without a proof of concept.
