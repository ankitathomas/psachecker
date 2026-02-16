Based on https://github.com/stlaz/psachecker, the psachecker checks local or on-cluster workloads to evaluate the most restrictive PSA level for a set of manifests or a namespace to enable all their workloads to run unimpeded. 

### Building

You can compile from source by running `make build` to the root of the repository, or `make install` to install the `psachecker` binary to `$GOBIN`

### Usage

#### inspect-workloads
The `inspect-workloads` subcommand checks one or more manifests for their most restrictive supported PSA level. The command also supports the `-R` flag to recursively check all manifests in a directory.

`./kubectl-psachecker inspect-workloads -f <workload_manifest_path> [-f <workload_manifest_path> ...] [opts]`

PodSpecTemplates on all resources, including ClusterServiceVersions are checked.

#### inspect-cluster
The inspect-cluster subcommand checks the most restrictive supported PSA level for one or all namespaces on the cluster

`./kubectl-psachecker inspect-cluster [-n namespace] [--updates-only]`
