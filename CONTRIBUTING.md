# Contributing to Wreck-It Ralph

Thanks for your interest in contributing! This document outlines how to get started.

## Code of Conduct

Be respectful, constructive, and professional. We're all here to build better security tools.

## Getting Started

### Prerequisites

- .NET 10 SDK (Windows)
- Claude CLI installed and configured
- Playwright MCP server (optional, for browser automation)

### Building

```bash
dotnet build
```

### Running Tests

```bash
dotnet test
```

### Running a Single Test

```bash
dotnet test --filter "FullyQualifiedName~YourTestName"
```

## How to Contribute

### Reporting Bugs

1. Check existing issues first
2. Open a new issue with:
   - Clear description of the bug
   - Steps to reproduce
   - Expected vs actual behavior
   - Environment details (OS, .NET version)

### Suggesting Features

1. Open an issue tagged as "enhancement"
2. Describe the use case
3. Explain why existing functionality doesn't cover it

### Submitting Pull Requests

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Make your changes
4. Run tests (`dotnet test`)
5. Commit with clear messages
6. Push to your fork
7. Open a Pull Request

### PR Guidelines

- Keep PRs focused on a single change
- Include tests for new functionality
- Update documentation if needed
- Follow existing code style

## Architecture Overview

See [CLAUDE.md](CLAUDE.md) for detailed architecture documentation.

Key principles:

- **Hooks over prompts**: When you need Claude to do something reliably, use hooks (enforcement) not prompt instructions (suggestions)
- **Safety first**: All changes must maintain or improve safety controls
- **Typed JSON protocol**: Status and findings use typed JSON blocks, not regex parsing

## Code Style

- Follow existing patterns in the codebase
- Use meaningful variable/method names
- Add XML doc comments for public APIs
- Keep methods focused and small

## Testing

- Write unit tests for new functionality
- Test edge cases, not just happy paths
- Mock external dependencies (Claude CLI, file system)

## Questions?

Open an issue tagged "question" and we'll help out.

## License

By contributing, you agree that your contributions will be licensed under the MIT License.
