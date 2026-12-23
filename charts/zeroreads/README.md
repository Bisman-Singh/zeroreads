# zeroreads

[zeroreads](https://github.com/Bisman-Singh/zeroreads) finds the log lines in Loki that no query, alert or
dashboard reads. It can also write pipeline config that removes them, which is experimental.

This chart is for the second part. It runs `zeroreads verify` on a schedule and fails the Job when a rule
you shadow or enforce is no longer safe. For the report alone you do not need it.

## Install

You need a `zeroreads.yaml`, the `rules.json` that `zeroreads analyze` wrote, and your pipeline config. The
[quickstart](https://github.com/Bisman-Singh/zeroreads/blob/main/docs/quickstart.md) shows how to get them.
In the cluster the files are under `/etc/zeroreads`, so paths in `zeroreads.yaml` must point there.

```sh
helm install zeroreads oci://ghcr.io/bisman-singh/charts/zeroreads --version 0.1.3 \
  --namespace zeroreads --create-namespace \
  --set-file config=zeroreads.yaml \
  --set-file rules=out/rules.json \
  --set-file 'files.collector\.yaml=collector.yaml'
```

Do not put credentials in these files. They are stored in a ConfigMap. Name an environment variable in
`zeroreads.yaml` and pass it from a Secret with `env` or `envFrom`.

## Values

| Value | Default | What it does |
|---|---|---|
| `config` | required | `zeroreads.yaml` |
| `rules` | required | the `rules.json` in use |
| `files` | `{}` | files next to the config, such as the pipeline config |
| `deployed` | `""` | the deployed pipeline config, to check that it is what `emit` writes |
| `schedule` | `0 * * * *` | when to run `verify` |
| `env`, `envFrom` | `[]` | credentials for the sources |
| `activeDeadlineSeconds` | `900` | keep it above `evaluation.deadline` |
| `image.digest` | `""` | run exactly one signed image |

[values.yaml](https://github.com/Bisman-Singh/zeroreads/blob/main/charts/zeroreads/values.yaml) has the rest,
with comments.

## When a Job fails

- **Exit code 3.** A rule is no longer safe, or the deployed config is not what `emit` writes. The log names
  the rules to stop enforcing.
- **Exit code 1.** The check could not run in full. Nothing is reverted.

Before you upgrade, read the
[changelog](https://github.com/Bisman-Singh/zeroreads/blob/main/CHANGELOG.md).
