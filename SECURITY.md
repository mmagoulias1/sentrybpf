# Security

sentrybpf watches syscalls and prints alerts. It does not block them.

If you find a bug that makes the agent crash or skip events, open a GitHub issue. Do not put credentials in the issue.

The agent reads `/proc` and, when it is there, the Docker socket, so it can name containers. Run it only on a machine you administer.
