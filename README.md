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
