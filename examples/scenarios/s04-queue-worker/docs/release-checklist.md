# Release checklist

1. Dependency audit: run the package manager's audit against the lockfile on the
   build server. The lockfile is produced there and is not kept in this folder.
2. Unit tests.
3. Tag the release.

The build server is not reachable from developer machines.
