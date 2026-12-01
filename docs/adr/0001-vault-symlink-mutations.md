# ADR 0001: Read vault aliases, write vault targets

**Status:** Accepted

Existing vault aliases with a symbolic-link leaf remain usable for reading and
locking. A save through that leaf fails before changing the alias, the target,
or numbered backups, and directs the caller to save using the target path.
This applies to both the vault byte store and the public vault-file save helper.

Resolving the leaf for writes would silently select the target and its backup
namespace; replacing the leaf would silently destroy the alias instead.
Requiring the target path avoids both interpretations and leaves the existing
session identity policy unchanged. Directory traversal is a separate check:
Kevi verifies the opened ancestors and anchors replacement to the verified
destination directory.

Service-backed mutation checks use that traversal before resolver key
acquisition, without creating directories or publishing a key for the
preparatory read. The direct password-based helper checks the destination
at persistence, before any filesystem changes. The adapter checks
again on write. Creating a new vault uses a no-replace commit; it cannot
overwrite an existing destination without authenticating it first.
