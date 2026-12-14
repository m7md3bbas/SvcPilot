## Summary
Briefly describe the change and link any related issue (e.g., `Fixes #12`).

## Type of Change
- [ ] Bug fix
- [ ] New feature
- [ ] Security / hardening improvement
- [ ] Documentation / tests

## Testing Performed
- [ ] `dotnet build ServiceAccountGuard.sln -c Release` succeeds with 0 warnings/errors
- [ ] `dotnet test ServiceAccountGuard.sln -c Release` passes all tests
- [ ] Verified in Demo Mode (and/or isolated test lab)

## Security & Privacy Checklist
- [ ] No real company names, domains, hostnames, IPs, logs, or screenshots included
- [ ] No passwords are persisted to disk, logs, settings, or registry
- [ ] SQL Server updates still use SQL Server WMI (`SetServiceAccount`), not generic `Win32_Service`
- [ ] Documentation updated (`README.md`, `SECURITY.md`, etc.) where needed
