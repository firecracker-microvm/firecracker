# Optional Features

Firecracker and the jailer have optional Cargo features for development and
debugging. Release binaries enable none of them.

| Feature   | Binaries            | Documentation                     |
| --------- | ------------------- | --------------------------------- |
| `fuzzing` | firecracker         | [Fuzzing](fuzzing.md)             |
| `gdb`     | firecracker         | [GDB debugging](gdb-debugging.md) |
| `tracing` | firecracker, jailer | [Tracing](tracing.md)             |

## Checking enabled features

`--version` reports the enabled features as
[semantic versioning](https://semver.org/spec/v2.0.0.html) build metadata,
sorted and separated by dots. Binaries without features have no build metadata:

```console
$ firecracker --version
Firecracker v1.20.0-dev+gdb.tracing
$ jailer --version
Jailer v1.20.0-dev+tracing
```

Firecracker returns the same version from `GET /` and `GET /version`.
