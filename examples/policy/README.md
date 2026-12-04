# Example policies

The Compose examples mount this directory and load `policy.yaml`. To try the
other policy, copy it over `policy.yaml`; live reload applies the change.

| File | Behavior |
| --- | --- |
| `policy.yaml` | Allows only `github.com` |
| `policy-default-allow.yaml` | Allows everything except its denylist |

Domain lists accept exact names, wildcards, and regular expressions:

```yaml
domains:
  - 'github.com'
  - '*.example.com'
  - 'bucket.*.r2.example.com'
  - '/cache-[0-9]+\.example\.com/'
```

`*` can cross dots. Use a regular expression when a match must stay within one
domain label.

A grant allows one exact host until a set time, then lapses on its own:

```yaml
grants:
  - entry: 'api.example.com'
    expires: '2026-12-01T06:00:00Z'
```

See the main [policy guide](../../docs/policy.md) for grants, denylist, learning,
and audit modes.
