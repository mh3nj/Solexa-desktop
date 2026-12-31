# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | yes |
| older | no |

## Reporting a vulnerability

Report vulnerabilities privately. Do not open a public issue.

1. Open the repository on GitHub.
2. Go to the Security tab.
3. Select "Report a vulnerability".
4. Describe the issue, the affected version, the steps to reproduce it and the impact.

You can expect an initial reply within a few days. Please keep the details private until a fix is released.

## Scope and design notes

SOLEXA runs on the local machine and stores its state in the app data folder (`ai.solexa.desktop`). The core library applies these controls:

- Outbound URL validation blocks non-HTTP schemes, embedded credentials, internal host names and private, loopback, link-local or multicast IP ranges. DNS results are checked when DNS resolution is enabled.
- Workspace file tools are confined to the folder the user selects, with canonical path checks that reject traversal and symlink escapes.
- Untrusted content is sanitized, wrapped in provenance markers and scanned for common prompt-injection phrases before it reaches a model prompt.
- Extension manifests are validated, the child process starts with a cleared environment, entrypoints must stay inside the workspace and every run has a hard timeout.
- Extensions that declare sensitive permissions need an explicit confirmation before they can be enabled.
- Secret references such as `env:OPENAI_API_KEY` are resolved at run time and are not written to the store.

Provider settings saved in the app, including any API key typed into the provider form, are stored in the local store on disk. Treat the app data folder as sensitive. Provider keys are sent only to the endpoint the user configured.
