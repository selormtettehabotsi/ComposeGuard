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
