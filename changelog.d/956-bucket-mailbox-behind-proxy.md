### Fixed: a bucket mailbox works behind a proxy on a host without public DNS

- A relay or outside sensor whose only way out is a proxy, and which cannot resolve public names, was refused before
  the proxy. The host named by the endpoint in the host's own mailbox file is now sent to the proxy, which resolves it.

### Security: the trust is one exact host for one client

- `httpsec.SafeHTTPClientForHost` lets only its own client send that one name unresolved. Other unresolvable names,
  blocked addresses, IP literals and blocked host names are still refused, and no redirect is followed. Never pass it
  a name that comes from the platform or a job.
