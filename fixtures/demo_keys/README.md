# Demo keys: do not use

`age.key` is a throwaway private key, published on purpose so the fixtures decrypt on any machine.
Never encrypt anything real to it. Create your own with `safeinbox keygen <dir>`.

The sender's signing key was discarded at build time. Regenerate everything with
`python -m safeinbox.fixtures fixtures`.
