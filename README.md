# composeguard

Find security problems in **docker-compose files** and **Dockerfiles**, and see how to fix them in plain English.

    $ docker composeguard check samples/insecure/docker-compose.yml

    samples/insecure/docker-compose.yml
      [CRITICAL] DC001 Privileged container  (samples/insecure/docker-compose.yml:4)
          Found: web: privileged: True
          Risk:  A privileged container has almost the same access to the host as root on the host itself. ...
          Fix:   Remove "privileged: true" and grant only the specific capabilities or devices the service needs.

Image scanners look for known vulnerabilities *inside* your images. composeguard looks at how you *configure*
containers: exposed databases, hardcoded passwords, root users, a mounted Docker socket and more. Use it
alongside an image scanner, not instead of one.

composeguard is an independent project. It is not made or endorsed by Docker, Inc.

## Install

You need Python 3.10 or newer.

    pip install git+https://github.com/selormtettehabotsi/composeguard.git
    composeguard install-plugin      # optional: adds the "docker composeguard" command

Or run it from a Docker image that you build yourself:

    docker build -t composeguard https://github.com/selormtettehabotsi/composeguard.git
    docker run --rm -v "$PWD:/work:ro" composeguard

## Use

Every command works as `composeguard ...` or `docker composeguard ...`.

    composeguard check                                  # scan the current directory
    composeguard check compose.yml                      # scan one file
    composeguard check . --format html -o report.html   # HTML report
    composeguard check . --ignore DC008,DC009           # skip some rules
    composeguard rules                                  # list every rule

| Option | Meaning |
|--------|---------|
| `--format text\|json\|html` | Output format (default text) |
| `-o FILE` | Write the report to a file |
| `--min-severity LEVEL` | Hide findings below this level. Does not change the exit code |
| `--fail-on LEVEL\|never` | Exit 1 if a finding at or above this level exists (default high) |
| `--ignore IDS` | Skip rules, for example `DC008,DC009` |

Exit codes: 0 no finding at the `--fail-on` level, 1 findings at that level, 2 usage error or a file that could not be checked.

To check pull requests automatically, copy [docs/ci-example.yml](docs/ci-example.yml).

## Rules (22)

| ID | Problem | Severity |
|----|---------|----------|
| DC001 | Privileged container | Critical |
| DC002 | Docker socket mounted into a container | Critical |
| DC003 | Host network mode | High |
| DC004 | Secret hardcoded in environment | High |
| DC005 | Sensitive port published on all interfaces | High |
| DC006 | Dangerous Linux capabilities added | High |
| DC007 | Host process or IPC namespace shared | High |
| DC008 | No non-root user set for the service | Low |
| DC009 | no-new-privileges not set | Low |
| DC010 | Service explicitly runs as root | High |
| DC011 | Image is not pinned to a version | Medium |
| DC012 | Entire host filesystem mounted | Critical |
| DC013 | Sensitive host directory mounted as writable | High |
| DC014 | Kernel security profile disabled | High |
| DF001 | Container runs as root | High |
| DF002 | Base image is not pinned to a version | Medium |
| DF003 | Secret hardcoded in ENV or ARG | High |
| DF004 | ADD used with a remote URL | Medium |
| DF005 | No HEALTHCHECK defined | Low |
| DF006 | Remote script piped into a shell | High |
| DF007 | sudo used or installed in the image | Medium |
| DF008 | SSH port 22 exposed | Medium |

Rules are YAML files in `src/composeguard/rules/`. See [CONTRIBUTING.md](CONTRIBUTING.md) to add one.
CIS section numbers follow common numbering, so check them against the benchmark version you cite.

## Evaluation

composeguard was run on 28 real files (13 compose files, 15 Dockerfiles) from four public projects.

- **Compose files:** 83 findings. Trivy 0.76.1, Checkov 3.4.0 and Hadolint 2.15.1 reported none on the same files.
- **Dockerfiles:** in version 0.2.0, the root user, missing HEALTHCHECK and unpinned image findings matched
  Trivy and Checkov on exactly the same files.
- **False alarms:** in version 0.2.0, 5 of 53 findings that could be verified were wrong, and the rule was then fixed.
  The author did the review on the same files used for tuning, so expect a higher rate on new files.

Most compose findings are the low-severity DC008 and DC009. Files, method and raw outputs are in [evaluation/](evaluation/).

## Safety

- It only reads files. It uses no network and never runs anything it scans.
- Secret values are not printed for the problems it detects. Reports name the variable only.
- The HTML report has no scripts, escapes all content and sets a strict Content-Security-Policy. If you host it,
  send `frame-ancestors` as an HTTP header, because a meta tag cannot set it.

## Limits

- DC008 can be a false alarm when the image already sets a non-root user. Compose files do not show this.
- `extends`, `include`, profiles and values from `.env` files are not resolved. Each file is checked alone.
- Build arguments used in `FROM` lines are not resolved.
- It covers fewer Dockerfile style checks than Hadolint.

## Licence

MIT. See [LICENSE](LICENSE). Files in `evaluation/testset/` keep their original licences, in `evaluation/licenses/`.

Built by Selorm Tetteh-Abotsi. It started as a project for the CyberFox Society Cybersecurity Research &
Development Internship.
