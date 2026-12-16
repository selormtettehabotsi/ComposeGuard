# Contributing

Bug reports, false alarms and new rules are all welcome. For a false alarm, please include the smallest
compose file or Dockerfile that shows it, with any real secrets removed.

## Set up

    git clone https://github.com/selormtettehabotsi/composeguard.git
    cd composeguard
    python -m venv .venv
    source .venv/bin/activate        # Windows: .venv\Scripts\activate
    pip install -e ".[dev]"
    pytest -q

## Add a rule

Rules are in `src/composeguard/rules/`. A rule picks a check and gives it parameters, so many rules need
no Python:

    - id: DC015
      title: Short description of the problem
      severity: high              # low, medium, high or critical
      check: key_equals           # a name from COMPOSE_CHECKS in checks.py
      params: {key: some_key, value: bad_value}
      risk: What an attacker could do, in plain English.
      fix: What to change, with an example.
      reference: Where the advice comes from.

Add at least two tests in `tests/`: one file the rule must flag and one safe file it must not.
