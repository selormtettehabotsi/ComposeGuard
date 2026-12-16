# Changelog

## 0.3.0 (unreleased)

First release as composeguard. Versions 0.1 and 0.2 were the internship project "dockerscan".

**Added**

- `docker composeguard` CLI plugin, pip packaging and a Docker image.
- `check`, `rules` and `install-plugin` commands, and the `--ignore` option.
- New rules: DC007 (host namespaces), DC010 (explicit root user), DC012 (host `/` mounted),
  DC013 (writable system directories) and DC014 (security profile disabled).
- Detection of `${VAR:-default}` secrets, passwords inside URLs, port ranges, `CAP_` prefixes,
  `bash -c "$(curl ...)"` and heredocs.

**Changed**

- A file that cannot be read or parsed now gives exit code 2, so CI does not treat it as clean.
- `--min-severity` only changes what is shown. It no longer affects the exit code.
- A container-only port such as `"5432"` is now flagged, because Docker publishes it on a random host port.

**Fixed**

- Crashes on malformed compose files, and slow scans of YAML alias bombs.
- False alarms for a `USER` or `HEALTHCHECK` inherited from an earlier build stage, `ADD --checksum`,
  and settings such as `TOKEN_EXPIRE_MINUTES`.
- Passwords in URLs are hidden in reports.
