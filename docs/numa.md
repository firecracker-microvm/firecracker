# NUMA configuration

The optional `numa` configuration-file section explicitly lists guest domains,
their vCPUs, host CPUs, host NUMA nodes, RAM sizes and the NUMA distance matrix.
Guest proximity domains are numbered by array index. Host node IDs need not be
contiguous. This Firecracker implementation supports up to 64 vCPUs on x86_64
and aarch64 KVM. This mode requires `--enable-pci`.

```json
{
  "numa": {
    "nodes": [
      {
        "host_node": 0,
        "vcpus": [
          0
        ],
        "host_cpus": [
          0
        ],
        "memory_mib": 256
      },
      {
        "host_node": 1,
        "vcpus": [
          1
        ],
        "host_cpus": [
          1
        ],
        "memory_mib": 256
      }
    ],
    "distances": [
      [
        10,
        21
      ],
      [
        21,
        10
      ]
    ]
  }
}
```

CPU and RAM totals must match the machine configuration. CPU membership and
effective affinity are validated before startup. RAM receives `MPOL_BIND` before
first touch or VFIO pinning, and each vCPU pins to its supplied host CPU before
entering KVM. ACPI SRAT/SLIT on x86_64 and device-tree NUMA properties on
aarch64 describe the supplied guest layout. ARM distances must be symmetric. The
caller must select and reserve suitable host resources; CPU affinity alone does
not reserve a CPU.

On aarch64, CPU and RAM nodes carry `numa-node-id` and `distance-map` describes
the configured distances. Memory descriptions include every RAM fragment,
excluding MMIO holes and the initial reserved system-memory area. Separate PCI
roots require distinct caller-configured `segment` IDs, and their NUMA affinity
is published as `numa-node-id`; see [PCI topology](pci-numa.md).

RAM ranges follow `machine-config.pci_mmio64` when supplied, then split at NUMA
boundaries. PCI MMIO holes do not count toward a domain's RAM total.

For a jailed VM, pass `--numa-node <host-node>` for every selected host node.
The jailer copies only the CPU-membership metadata needed for validation.
Snapshots, ballooning, memory hotplug and memfd-backed RAM are unsupported in
this mode. Configurations without `numa` retain their existing behavior.
