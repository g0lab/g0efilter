# Build from source

From the repository root, build and start the agent and a test container with
Docker:

```sh
docker compose -f examples/build/compose.yaml up --build
```

For rootless Podman, install a Compose provider and run:

```sh
podman compose -f examples/build/compose.yaml up --build
```

Try it as in the [default example](../README.md), adding
`-f examples/build/compose.yaml` to each `docker compose` command. Use the same
command with `down` to stop the example.

The `build-only` profile also builds the controller image:

```sh
docker compose -f examples/build/compose.yaml --profile build-only build
```
