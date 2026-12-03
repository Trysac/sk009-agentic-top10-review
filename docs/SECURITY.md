# Security Model

## Threat Model

`agentic-top10-review` inspects untrusted source repositories and configuration files. To prevent denial-of-service or code execution during analysis:

- **Defended**: The application prevents arbitrary code execution by performing static analysis only; no code is ever executed or imported. It protects against excessive resource consumption via strict limits on file size, directory depth, and total scanned file count.
- **Not Defended**: The tool does not perform sandboxing for malicious files that might attempt to exploit the scanner's parser itself, nor does it perform remote sandbox analysis of agent runtime environments.
- **Strict Resource Caps**: Enforces `MaxFileSizeBytes` (1 MiB), `MaxFilesScanned` (2000), `MaxLineLength` (8192 bytes), and `MaxDirectoryDepth` (16).
- **Sanitized Errors**: `ReviewError` caps error messages to 200 characters and never echoes file bodies or potential secrets.