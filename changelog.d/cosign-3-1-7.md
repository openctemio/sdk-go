### Security: the tool pack CI templates sign with cosign 3.1.7

- `openctem tool init` and `ci/github`, `ci/gitlab` name cosign 3.1.7. The GitHub template took the version the installer action shipped with (3.0.6), the GitLab template installed 2.5.0. cosign 3.1.6 fixes four advisories in how signatures are verified.
- A pack created earlier keeps its own copy of the workflow: set `cosign-release: v3.1.7` on the cosign step (GitHub), or install `github.com/sigstore/cosign/v3/cmd/cosign@v3.1.7` (GitLab).
- On GitLab this moves from cosign 2 to 3, which stores the signature as a Sigstore bundle, as the GitHub template already did.
