# Scylla Doctor
Scylla Doctor is an advising and troubleshooting tool which determines within seconds the node status regarding to system requirements, configurations and tuning.

## Usage
Scylla Doctor requires Scylla distribution package to be installed.

Scylla Doctor can be executed the following way depending on the installation type:

| Installation type      | Executable name   |
|------------------------|-------------------|
| Sources                | scylla_doctor.py  |
| Self-contained archive | scylla_doctor.pyz |
| OS package             | scylla-doctor     |

#### How to run it
* `sudo /opt/scylladb/python3/bin/python3 scylla_doctor.py` to run a quick check locally
* use `--save-vitals [filename.json]` to save vitals for further analysis (collector `output` omitted by default; use `--include-output` to keep it)
* use `--load-vitals [/path/to/vitals.json]` to analyze data from vitals file (instead of local environment).

### Arguments
See `scylla_doctor.py --help` for details

## Full list of available Collectors and Analyzers
See `scylla_doctor.py --help` for details

## Collectors and Analyzers reference

### Collectors

| Collector                                   | Data collected                                                                                                                                                          |
|---------------------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `PathsCollector`                            | Configured Scylla directory paths                                                                                                                                       |
| `ClockSourceCollector`                      | Current clock source from `/sys/devices/system/clocksource/clocksource0/current_clocksource`                                                                            |
| `CPUSpecificationsCollector`                | CPU flags and logical core count via `lscpu` and `/proc/cpuinfo`                                                                                                        |
| `CPUScalingCollector`                       | CPU scaling governor value; status of CPU scaling services (cpupower, scylla-cpupower, etc.); skipped in containers                                                     |
| `CPUSetCollector`                           | CPU mask from `cpuset.conf`; CPU mask from `perftune.yaml`; their bitwise intersection                                                                                  |
| `CoredumpCollector`                         | Coredump sysctl config files; status of `var-lib-systemd-coredump.mount` service; skipped in containers                                                                 |
| `ClientConnectionCollector`                 | Per-client-IP rows from `system.clients`: driver name, driver version, port                                                                                             |
| `FirewallRulesCollector`                    | Output of `iptables -L -v`; skipped in a container without `CAP_NET_ADMIN`                                                                                              |
| `MaintenanceEventsCollector`                | Scheduled maintenance events from cloud provider metadata API                                                                                                           |
| `InfrastructureProviderCollector`           | Cloud provider name, instance type, CPU platform (from cloud metadata API)                                                                                              |
| `IPAddressesCollector`                      | Output of `ip addr show` for every NIC                                                                                                                                  |
| `KernelRingBufferCollector`                 | Output of `dmesg -T`; skipped in a container without `CAP_SYSLOG` on the host                                                                                           |
| `NICsCollector`                             | NIC names, driver, and link speed via `ethtool`                                                                                                                         |
| `NodePlatformCollector`                     | Node platform type: `CONTAINER`, `CLOUD`, `VM`, or `BAREMETAL`                                                                                                          |
| `NTPStatusCollector`                        | NTP enabled and clock-synchronized flags from `timedatectl show`; skipped in containers                                                                                 |
| `NTPServicesCollector`                      | Active status of NTP-related services (systemd-timesyncd, chronyd, ntpd, etc.) and whether chronyd is installed; skipped in containers                                                                   |
| `ChronyStatusCollector`                     | Chrony synchronization state from `chronyc tracking` leap status                                                                                                      |
| `ComputerArchitectureCollector`             | CPU architecture and kernel version from `uname --all`                                                                                                                  |
| `OSCollector`                               | OS distribution name and version from `/etc/os-release`                                                                                                                 |
| `PerftuneSystemConfigurationCollector`      | `perftune.py --dry-run` recommendations (file values and sysctl params) and their actual current values; skipped in a container without perftune.yaml                   |
| `PerftuneYamlDefaultCollector`              | Default `perftune.yaml` content and CPU mask as generated by `perftune.py --dump-options-file`; skipped in containers                                                   |
| `RAIDSetupCollector`                        | Parsed `/proc/mdstat`: personalities, arrays (state/level/sorted members), unused devices                                                                               |
| `NVMeDevicesCollector`                      | NVMe namespace devices and whether each is mounted or used by an active software RAID (AWS root EBS volume excluded); skipped in containers                              |
| `NitroDetailedStatsCollector`               | Detailed NVMe performance statistics (`nvme amzn stats --details`) for the NVMe devices used by Scylla on AWS Nitro instances; skipped off-AWS, without `nvme-cli` or when `nvme amzn stats` is unsupported |
| `RAMCollector`                              | Total RAM from `free` and `/proc/meminfo`                                                                                                                               |
| `RsyslogCollector`                          | Content of `/etc/rsyslog.d/scylla.conf`                                                                                                                                 |
| `SysctlCollector`                           | Values of `fs.aio-max-nr`, `fs.file-max`, `fs.nr_open`                                                                                                                  |
| `IPRoutesCollector`                         | `ip route show match` output for each Scylla address (listen, broadcast, rpc, api)                                                                                      |
| `CqlshCollector`                            | CQL connectivity check via `cqlsh HELP`                                                                                                                                 |
| `ScyllaClusterSchemaDescriptionCollector`   | Full schema text from `DESC SCHEMA` (masked from the cluster diff; schema agreement is checked by `ScyllaClusterSchemaAnalyzer`)                                         |
| `ScyllaClusterSchemaCollector`              | Schema version-to-node-IP mapping from `/storage_proxy/schema_versions` REST API                                                                                        |
| `RaftTopologyRPCStatusCollector`            | Ongoing Raft topology RPC status from `/storage_service/raft_topology/cmd_rpc_status` REST API                                                                          |
| `ScyllaClusterStatusCollector`              | Sets of up/down/joining/leaving/moving node IPs from gossiper REST API                                                                                                  |
| `ScyllaClusterSystemKeyspacesCollector`     | Rows of `system_schema.keyspaces`: keyspace names and replication settings                                                                                              |
| `ScyllaClusterTablesDescriptionCollector`   | Rows of `system_schema.tables` and `system_schema.views` (materialized views, secondary indexes; CDC log tables included as regular tables): names, compaction, compression, and other schema metadata. Each row is tagged with `table_kind` (`table`/`view`) |
| `ScyllaConfigurationFileCollector`          | Parsed `scylla.yaml` with default substitution and DNS resolution for address fields; credential values (AWS access keys and session token, Azure client secret, LDAP bind password, KMIP password, initial superuser password hash, any other key ending in `password` or `passwd`) are redacted, and the verbose output shows the parsed file |
| `ScyllaConfigurationFileNoParsingCollector` | Raw (unparsed) `scylla.yaml` values as strings; credential values are redacted                                                                                          |
| `ScyllaExtraConfigurationFilesCollector`    | All files under `scylla_directory_configs`: `io.conf`, `cpuset.conf`, `perftune.yaml`, `io_properties.yaml`, etc.; credential values and flags are redacted            |
| `ScyllaBinaryCollector`                     | Path to the `scylla` binary                                                                                                                                             |
| `ScyllaLimitNOFILECollector`                | `LimitNOFILE` value from `scylla-server.service` environment, as reported by systemd (a number or `infinity`); skipped in containers                                    |
| `ScyllaLogsCollector`                       | Scylla logs from `journalctl --unit=scylla-server` (saved to a compressed file); skipped in containers                                                                  |
| `ScyllaManagerAgentLogsCollector`           | Scylla Manager Agent logs from `journalctl --unit=scylla-manager-agent` (saved to a compressed file; skipped in containers and when the agent is not installed)                            |
| `ScyllaServicesCollector`                   | Active and autostart status of Scylla-related services                                                                                                                  |
| `ScyllaSeedsCollector`                      | Seed addresses from `scylla.yaml`; TCP connectivity result to each seed (IPv4 and IPv6)                                                                                 |
| `ScyllaSSTablesCollector`                   | All files under `scylla_directory_var/data`: `data.sstables[directory][sstable stem] = {component suffix: size}`, plus `data.other_files[directory] = {name without '-': size}`. A size is in bytes, `null` when the file could not be read (e.g. compacted away meanwhile); a snapshot hardlink repeats the size of its live file |
| `ScyllaSystemConfigurationFilesCollector`   | Parsed contents of `scylla-server`, `scylla-jmx`, and `scylla-housekeeping` sysconfig files; credential command line flags (e.g. `--ldap-bind-passwd`) are redacted     |
| `GossipInfoCollector`                       | Per-host gossip application state (HOST_ID, TOKENS, SCHEMA, DC, RACK, STATUS, SUPPORTED_FEATURES, CDC_GENERATION_ID, etc.) from `/failure_detector/endpoints/` REST API |
| `TokenMetadataHostsMappingCollector`        | IP-to-host-UUID mapping from `/storage_service/host_id` REST API                                                                                                        |
| `RaftGroup0Collector`                       | Raft Group0 ID, upgrade state, and member host IDs from `system.scylla_local` and `system.raft_state`                                                                   |
| `SystemPeersLocalCollector`                 | Per-host info (host_id, DC, rack, tokens, schema_version, etc.) from `system.peers` and `system.local`                                                                  |
| `SystemClusterStatusCollector`              | Per-host cluster status from `system.cluster_status`                                                                                                                    |
| `SystemTopologyCollector`                   | Rows of `system.topology` with Raft topology upgrade state (no rows, not a failure, if the table is missing); detects whether Consistent Topology is supported          |
| `SystemTabletsCollector`                    | Tablet ownership from `system.tablets` (nested `data.tables`; ownership columns only; masked from cluster drift)                                                        |
| `LargePartitionsCellsRowsCollector`         | Rows from `system.large_partitions`, `system.large_cells`, and `system.large_rows`                                                                                      |
| `RolePermissionsCollector`                  | Rows from `system.role_permissions`                                                                                                                                     |
| `RolesCollector`                            | Role metadata from `system.roles` (`role`, `is_superuser`, `can_login`, `member_of`; `salted_hash` omitted)                                                              |
| `ServiceLevelsCollector`                    | Service levels from `system.service_levels_v2` (keyed by `service_level`; includes `shares`, `timeout`, `workload_type`)                                                |
| `DefaultCredentialsCollector`               | Default `cassandra` user login state: `not_verified` / `denied` / `allowed` (probe runs only for password-capable authenticators)                                        |
| `SystemConfigCollector`                     | All Scylla runtime parameters from `system.config`: name, value, source, and type; credential values are redacted                                                       |
| `ScyllaVersionCollector`                    | Scylla version string, edition (oss/enterprise/development; 2025.1+ is enterprise), installed Scylla packages                                                           |
| `SELinuxCollector`                          | Content of `/etc/selinux/config`                                                                                                                                        |
| `ServiceManagerCollector`                   | Service manager type (e.g. systemd)                                                                                                                                     |
| `StorageConfigurationCollector`             | For each Scylla data directory: underlying devices (NVMe/non-NVMe, plus those detected as network-attached such as AWS EBS), filesystem type, mount point, mount options, total and free storage size; skipped in a container where perftune.py cannot see the block device nodes|
| `SwapCollector`                             | Total swap size from `/proc/swaps`                                                                                                                                      |
| `TCPConnectionsCollector`                   | All TCP connections from `ss --all --tcp`                                                                                                                               |
| `SDVersionCollector`                        | Scylla Doctor version from the version file                                                                                                                             |
| `CollectionTimeCollector`                   | Local date and time of the collection, with its UTC offset; left out of the cluster diff                                                                                |
| `HypervisorTypeCollector`                   | Hypervisor type from `systemd-detect-virt` (e.g. `kvm`, `xen`, `none`)                                                                                                  |
| `ProcInterruptsCollector`                   | Content of `/proc/interrupts`; skipped in a container where /proc/interrupts is masked                                                                                  |
| `LSPCICollector`                            | Output of `lspci -vvv`                                                                                                                                                  |
| `SeastarCPUMapCollector`                    | Output of `seastar-cpu-map.sh -n scylla` and the parsed shard to CPU mapping                                                                                             |
| `NodetoolCFStatsCollector`                  | Output of `nodetool cfstats`                                                                                                                                            |
| `ScyllaTablesCompressionInfoCollector`      | Per-table compression ratio from `/column_family/metrics/compression_ratio` REST API                                                                                    |
| `ScyllaTablesUsedDiskCollector`             | Per-table used disk space from `/column_family/metrics/total_disk_space_used` REST API                                                                                  |

A collector whose tool is not installed (`lscpu`, `ethtool`, `lspci`, `ss`, `mount`, `taskset`, `systemd-detect-virt`,
...) is skipped with `'<tool>' not installed` instead of failing; install the package to collect it.

### Analyzers

| Analyzer                                          | Check performed                                                                                                                                                        |
|---------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `ClockSourceAnalyzer`                             | Clock source is one of the recommended values: `tsc`, `kvm-clock`, `hyperv_clocksource_tsc_page` or `arch_sys_counter`                                                 |
| `CPUInstructionSetAnalyzer`                       | CPU has the required `sse4_2` flag (skipped on non-x86 architectures)                                                                                                  |
| `CPUScalingAnalyzer`                              | CPU scaling is supported and at least one CPU scaling service is active (skipped when CPU scaling is not supported, e.g. on GCP n2 VMs)                                                                       |
| `CPUSetAnalyzer`                                  | CPU set in `cpuset.conf` is a subset of the CPU mask in `perftune.yaml`                                                                                                |
| `CoredumpAnalyzer`                                | `var-lib-systemd-coredump.mount` is active and coredump sysctl config is correctly set up                                                                              |
| `DeveloperModeAnalyzer`                           | Developer mode is disabled (`DEV_MODE` is not `1` in `dev-mode.conf`)                                                                                                  |
| `RaftEnablementAnalyzer`                          | If `consistent_cluster_management` is enabled: Raft Group0 exists and `group0_upgrade_state` is `use_post_raft_procedures`                                             |
| `RaftTopologyEnablementAnalyzer`                  | All rows in `system.topology` have `upgrade_state = done` (skipped if Consistent Topology is not supported)                                                            |
| `ScyllaCleanupStateAnalyzer`                      | No node has `cleanup_status = needed` in `system.topology` (warning; skipped if no node has a cleanup status: Scylla does not track it or no Consistent Topology)      |
| `GossipInfoConsistencyAnalyzer`                   | Hosts that do not support Consistent Topology have `TOKENS` and `CDC_GENERATION_ID` in their GossipInfo                                                                |
| `TopologyConsistencyAnalyzer`                     | Host UUID sets are identical across GossipInfo, TokenMetadata, Raft Group0, `system.peers`/`system.local`, and `system.cluster_status`                                 |
| `DriverVersionAnalyzer`                           | Connected client drivers are at or above the minimum required version; warns if below the latest version                                                               |
| `ClientCQLTimeoutAnalyzer`                        | Connected CQL clients that report `DRIVER_CONFIG` use a request timeout (`query.defaults.request.timeout-ms`) strictly greater than the largest configured server-side request timeout in `system.config`; skipped when no client reported one |
| `IOSetupAnalyzer`                                 | `io.conf` has `SEASTAR_IO` pointing to `io_properties.yaml`                                                                                                            |
| `KernelVersionAnalyzer`                           | Kernel version is >= 3.15                                                                                                                                              |
| `MemoryTuningAnalyzer`                            | `MEM_CONF` is set in `memory.conf`                                                                                                                                     |
| `NICsAnalyzer`                                    | At least one NIC meets the recommended speed threshold (default 10 Gbps) — skipped by default on AWS and GCP; on AWS: enhanced networking and VPC are enabled          |
| `NodeInstanceTypeAnalyzer`                        | Cloud instance type (AWS i3/i3en/i4i/i7i/i7ie/i8g/i8ge, GCP n2/n2d/z3, Azure Lsv2/Lsv3, OCI VM.DenseIO.E5.Flex) is in the recommended list                              |
| `NTPStatusAnalyzer`                               | NTP is enabled and the system clock is synchronized (via `timedatectl`)                                                                                                |
| `NTPServicesAnalyzer`                             | At least one NTP service (systemd-timesyncd, chronyd, ntpd, etc.) is active; warns when chronyd is installed but another service keeps time                                                                                            |
| `ChronyStatusAnalyzer`                            | Chrony leap status from `chronyc tracking` is not `Not synchronised`                                                                                                    |
| `ComputerArchitectureAnalyzer`                    | CPU architecture is one of `x86_64`, `arm64`, `aarch64`, `ppc64`                                                                                                       |
| `OSSupportAnalyzer`                               | OS distribution and version is officially supported for the running ScyllaDB version (matrix from docs.scylladb.com)                                                   |
| `PerftuneAnalyzer`                                | All system file and sysctl values match the recommendations from `perftune.py` (based on `perftune.yaml`)                                                              |
| `PerftuneCpuMaskAnalyzer`                         | CPU mask from `perftune.yaml` matches the default CPU mask generated by `perftune.py`                                                                                  |
| `PerftuneYamlAnalyzer`                            | `perftune.yaml` content matches what `scylla_sysconfig_setup` would generate (ignoring `mode` and `irq_cpu_mask`)                                                      |
| `RAIDSetupAnalyzer`                               | If any Scylla data directory is on a software RAID, the RAID level is RAID0                                                                                            |
| `UnusedNVMeDevicesAnalyzer`                       | Warns if NVMe devices are present but not mounted and not used by an active software RAID                                                                              |
| `DiskPerformanceExceededAnalyzer`                 | Warns if the IO demand has exceeded the disk or the instance IOPS/throughput limits (AWS Nitro NVMe counters)                                                          |
| `RAMAnalyzer`                                     | Total RAM and RAM-per-lcore meet minimum (4 GB total, 0.5 GB/lcore) and recommended (16 GB total, 4 GB/lcore) thresholds                                               |
| `RsyslogAnalyzer`                                 | `/etc/rsyslog.d/scylla.conf` exists (rsyslog is configured for Scylla)                                                                                                 |
| `AIOMAXNRAnalyzer`                                | `fs.aio-max-nr` ≥ `shards × 11026 + 65536`                                                                                                                             |
| `AssignedNICsAnalyzer`                            | All NICs through which Scylla addresses route are listed in `perftune.yaml` `nic` field                                                                                |
| `ScheduledMaintenanceEventAnalyzer`               | No pending cloud provider maintenance events (skipped on non-cloud or unsupported platforms)                                                                           |
| `ScyllaBroadcastAddressAnalyzer`                  | `broadcast_address` does not resolve to loopback or 0.0.0.0                                                                                                            |
| `ScyllaClusterSchemaAnalyzer`                     | All cluster nodes share the same schema version                                                                                                                        |
| `ScyllaClusterSystemKeyspacesReplicationAnalyzer` | `system_auth`, `system_distributed`, `system_traces`, and `audit` use `NetworkTopologyStrategy` with RF ≥ min(3, node count); warns if RF is 0 in a DC. Skips leftover `system_auth` (System-auth-2) only once Consistent Topology's upgrade is `done` on all hosts (or `system_auth_v2` is present) |
| `ScyllaKeyspacesReplicationAnalyzer`              | All keyspaces except known system ones (`system`, `system_schema`, `system_replicated_keys`, `system_distributed_everywhere`, `system_auth_v2`) use `NetworkTopologyStrategy`; warns if a DC has RF 0. Skips leftover `system_auth` only once Consistent Topology's upgrade is `done` on all hosts (or `system_auth_v2` is present) |
| `ScyllaDeprecatedArgumentsAnalyzer`               | No deprecated `SCYLLA_ARGS` are in use (`--background-writer-scheduling-quota`, `--auto-adjust-flush-quota`, `--load-balance`, `--join-ring`, `--no-handle-interrupt`) |
| `FSFILEMAXAnalyzer`                               | `fs.file-max` ≥ `LimitNOFILE`; warns if below the recommended maximum value                                                                                            |
| `FSNROPENAnalyzer`                                | `fs.nr_open` ≥ `LimitNOFILE`; warns if below the recommended value (1073741816)                                                                                        |
| `ScyllaInternodeCompressionAnalyzer`              | `internode_compression` equals the recommended value (default: `all`)                                                                                                  |
| `ScyllaLimitNOFILEAnalyzer`                       | `LimitNOFILE` ≥ 10000 (minimum); warns if < 500000 (recommended). `infinity` is checked as `fs.nr_open`, the ceiling systemd clamps it to                               |
| `ScyllaListenAddressAnalyzer`                     | `listen_address` does not resolve to loopback or 0.0.0.0                                                                                                               |
| `ScyllaNICsDisksSetupAnalyzer`                    | `SET_NIC_AND_DISKS = yes` in the `scylla-server` sysconfig file                                                                                                        |
| `ScyllaRPCAddressAnalyzer`                        | `rpc_address` does not resolve to loopback or INADDR_ANY                                                                                                               |
| `ScyllaBroadcastRPCAddressAnalyzer`               | `broadcast_rpc_address` does not resolve to loopback or INADDR_ANY                                                                                                     |
| `ScyllaServicesAnalyzer`                          | All required Scylla services (scylla-server, scylla-jmx, node-exporter, scylla-housekeeping, scylla-manager-agent, scylla-fstrim.timer) are active and enabled         |
| `ScyllaSeedsAnalyzer`                             | All seed nodes listed in `scylla.yaml` are reachable                                                                                                                   |
| `ScyllaSnitchAnalyzer`                            | Snitch is provider-appropriate (`Ec2MultiRegionSnitch` on AWS, `GoogleCloudSnitch` on GCP, `GossipingPropertyFileSnitch` otherwise)                                    |
| `ScyllaSSTablesAnalyzer`                          | All SSTable files use the recommended format (auto-detected from `system.config`, default: `me`)                                                                       |
| `STCSInSchemaAnalyzer`                            | No tables or views use `SizeTieredCompactionStrategy`                                                                                                                  |
| `ZstdCompressionLevelAnalyzer`                    | ZSTD `compression_level` in table and view schema and in-memory `system.config` `sstable_compression_user_table_options` is ≤ recommended max (default: 4)             |
| `CloudCPUPlatformAnalyzer`                        | VM CPU platform matches the configured `expected_cpu_platform` (skipped if not configured or not applicable)                                                           |
| `ScyllaSupportAnalyzer`                           | Scylla version is not EOL (OSS ≥ 6.1, Enterprise ≥ 2024.1 by default)                                                                                                  |
| `ScyllaSystemConfigurationFilesAnalyzer`          | Required sysconfig files (`scylla-server`, `scylla-housekeeping` before 2026.4, `scylla-jmx`) are present                                                              |
| `ScyllaUpdateAnalyzer`                            | Scylla is at the latest available version (fetched from repositories.scylladb.com if not configured)                                                                   |
| `SELinuxAnalyzer`                                 | SELinux is disabled                                                                                                                                                    |
| `StorageTypeAnalyzer`                             | Data directories are on local NVMe devices (storage detected as network-attached, such as AWS EBS, counts as non-NVMe)                                                                                                                                   |
| `StorageRAMRatioAnalyzer`                         | Storage-to-RAM ratio is ≤ the recommended value (default: 105:1)                                                                                                       |
| `SwapAnalyzer`                                    | Swap size ≥ min(16 GB, RAM ÷ 3)                                                                                                                                        |
| `XFSAnalyzer`                                     | All Scylla data directories (data, commitlog, hints, view_hints) use XFS                                                                                               |
| `ScyllaConfigurationFileFormatAnalyzer`           | Tri-state (`restriction mode`) fields in `scylla.yaml` use allowed values (`true`, `false`, `warn`, `0`, `1`)                                                          |
| `ScyllaConfigurationConsistencyAnalyzer`          | All values in `scylla.yaml` match the in-memory runtime configuration (`system.config`); all in-memory params not in `scylla.yaml` have a default source               |
| `RaftTopologyRPCStatusAnalyzer`                   | No Raft topology RPC is ongoing/stuck                                                                                                                                  |
| `DisabledCompactionAnalyzer`                      | All tables and views have an active compaction strategy (not `NullCompactionStrategy` and not `enabled: false`)                                                        |
| `BrokenRolePermissionsAnalyzer`                   | Verifies that no role in `system.role_permissions` has a `null` permissions value                                                                                      |
| `AuthenticationAnalyzer`                          | Authentication is enabled; default `cassandra` role is absent; default `cassandra` user cannot log in with password `cassandra`                                        |

## Configuration
Scylla Doctor doesn't require any additional configuration in order to run. Its defaults are enough.
However, defaults can be overridden through an optional configuration file of using command line arguments.

| Parameter                                                              | Description                                                                                                               |
|------------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------------|
| -h                                                                     | Print help message                                                                                                        |
| -aofe, --abort-on-first-error                                          | abort when the first error happens                                                                                        |
| -cf CONFIGURATION_FILE, --configuration-file CONFIGURATION_FILE        | use a specific configuration file                                                                                         |
| -d, --detailed                                                         | show extra information (if available)                                                                                     |
| -v, --verbose                                                          | show all information gathered                                                                                             |
| -sov SECTION_OPTION_VALUE, --section-option-value SECTION_OPTION_VALUE | set/override the section option value using the provided SECTION_NAME,OPTION_NAME,VALUE_NAME tuple                        |
| -st TEST, --skip-test TEST                                             | skip a given TEST                                                                                                         |
| --save-vitals [Vitals file]                                            | After running collectors, store vitals in a file  (vitals.json by default). Collector `output` omitted unless included (see `--include-output`) |
| --load-vitals [Vitals file]                                            | Instead of running Collectors, load vitals from file (vitals.json by default)                                             |
| --include-output                                                       | Include collector `output` arrays in `--save-vitals` JSON (omitted by default to save space). Also `[General] include_output=yes` |
| -o, --output {full,short,json,html}[,...]                              | Comma-separated outputs, in any order, e.g. `--output full,html`. `full`: human-readable report (default), ending in a `Summary:` line (analyzer counts and the failed collectors; the collector counts when no analyzer ran); statuses are coloured on a terminal unless `NO_COLOR` is set. `short`: launch log. `json`: analyzer results as JSON; make it the only stdout output when the result is parsed (`--output json,html`). `html`: write a single-file HTML report next to the vitals file (`vitals.html` by default), see [HTML report](#html-report) |
| --print-filter PRINT_FILTER                                            | Regular expression filter to apply to Collectors and Analyzers names before printing. Print only those which name matches |
| --list-parameters [SECTION]                                            | Print configuration parameters and defaults for every collector and analyzer. Optional SECTION limits output to one section |
| --list-parameters-json                                                 | Output `--list-parameters` as JSON (implies `--list-parameters`)                                                                          |
| --version                                                              | Print Scylla Doctor version and exit                                                                                      |
| --vitals-version [Vitals file]                                         | Print version stored in a vitals file (vitals.json by default) and exit                                                   |
| --ignore-vitals-version                                                | Skip vitals version compatibility check when loading vitals from a file                                                   |

### HTML report

`--output html` writes one self-contained HTML file (no external scripts, styles or fonts, so it opens offline and can be attached to a ticket). The file is named after the vitals file with an `.html` extension: `vitals.html` by default, `node1.vitals.html` for `--save-vitals node1.vitals.json` or `--load-vitals node1.vitals.json`, and `node1.html.html` for a vitals file named `node1.html`, so the vitals are never overwritten. If the file cannot be written, an error goes to stderr and the other outputs are still printed.

The page has an Overview tab (counts, the failed and warning findings, a per-category summary of the analyzer results and the failed and skipped collectors) and one tab per category of checks (`Config`, `Network`, `Security`, `Storage`, `Topology`, ...). A tab lists its analyzers, then its collectors; expand a collector to see the collected data, and its output when run with `-d`/`-v` (or when the vitals were saved with it). `--print-filter` applies. The category of a collector or analyzer is the module it is defined in (`collectors/<category>.py`, `analyzers/<category>.py`).

### Filtering output
Output can be filtered using `--print-filter` parameter.

Examples

| Description                                             | Argument                                     |
|---------------------------------------------------------|----------------------------------------------|
| Print only Collector1 and Analyzer1 outputs             | `--print-filter 'Collector1\|Analyzer1'`     |
| Print all outputs BUT those of Collector1 and Analyzer1 | `--print-filter '(?!Collector1\|Analyzer1)'` |

One can add as many items in the constructs above as needed using `|` as a separator.

### Saving vitals
By default `--save-vitals` omits collector `output` (see `--include-output` or `[General] include_output`). Without include/`-v`/`-d`, collectors also skip retaining `output` in memory, except those that keep it by default (below). Cluster load/diff/analyze use collector `data` (and status/message/mask), so they stay compatible without include. Use an include option only when you need `output` after `--load-vitals` (e.g. `--verbose` / `--detailed` reprint, or tooling that reads `output`).

Collectors whose useful payload is raw command output with no structured `data` counterpart keep their `output` in saved vitals by default, even without the global setting: `FirewallRulesCollector`, `IPAddressesCollector`, `KernelRingBufferCollector`, `ScyllaClusterSchemaDescriptionCollector`, `TCPConnectionsCollector`, `ProcInterruptsCollector`, `LSPCICollector`, `NodetoolCFStatsCollector`. Override per collector with `[<Collector>] include_output = yes|no` (or `-sov <Collector>,include_output,no`); the per-collector switch is OR-ed with the global one, so `no` only takes effect when `--include-output` is off. Any other value is rejected at startup. `--list-parameters` shows the current default. `ScyllaClusterSchemaDescriptionCollector` additionally stores the `DESC SCHEMA` text in `data.schema` (masked from the cluster diff, as `DESC SCHEMA`'s per-node statement order would otherwise flag identical schemas as inconsistent; agreement is checked by `ScyllaClusterSchemaAnalyzer`).

### Vitals Version check
When loading vitals from a file (`--load-vitals`), Scylla Doctor verifies that the vitals version matches the running tool version.
If they differ, it exits immediately with an error like this (specific version values may vary):

```
Version mismatch: collected: 1.4 analyzer: 1.5
Vitals version mismatch. Use a correct Scylla Doctor version.
```

This check prevents parsing errors due to a vitals format change between different tool versions.
To override this check at your own risk, use `--ignore-vitals-version`.

Use `--version` to print the running Scylla Doctor version.
Use `--vitals-version [/path/to/vitals.json]` to print the version stored in a vitals file.

### Running inside a container

A node counts as a container when `/.dockerenv`, `/run/.dockerenv` or `/run/.containerenv` exists (Docker, Podman)
or when the `container` environment variable is set, which container managers export to the first process and the
ScyllaDB image sets to `oci`. `NodePlatformCollector` then reports `CONTAINER`. When the environment was reset (for
example by `sudo`), the variable is read from the first process (`/proc/1/environ`, readable as root). System
containers that set it to `lxc`, `lxc-libvirt` or `systemd-nspawn` run their own systemd and services, so they count
as hosts. Checks that cannot be answered from inside a container end as `SKIPPED` with the reason, never as `FAILED`.
Collectors that depend on host state are always skipped; the dmesg, iptables, `/proc/interrupts` and `perftune.py`
checks are skipped only when the container refuses them (see the collector table). Without `--network host`, a
privileged container lists its own network namespace's iptables rules, not the node's.

The stock ScyllaDB image ships few of the tools collectors use, so expect several `'<tool>' not installed` skips
there. Installing the package makes the collector run, except where the container also refuses the operation.

When no service manager runs in the container (for example `docker run --entrypoint scylla`), the Scylla service
counts as active if a `scylla` process is visible, so the CQL and REST collectors still run.

Collectors and analyzers that depend on a skipped collector are skipped too and repeat the reason, for example
`Required NTPStatusCollector was skipped: Not available for containers: timedatectl needs systemd-timedated, which a
container usually does not run`.

## Configuration file
Configuration file must have a Microsoft Windows INI format
Following sections are supported:

| Section name      | Description                           |
|-------------------|---------------------------------------|
| General           | Global options: `include_output` (same as `--include-output`) |
| DefaultPaths      | Definitions of paths (see more below) |
| CQL               | CQL credentials                       |
| \<Collector name> | Specific Collector parameters         |
| \<Analyzer name>  | Specific Analyzer parameters          |

Note that the configuration file supports a `BasicInterpolation` as described
here: https://docs.python.org/3.8/library/configparser.html#interpolation-of-values.



### DefaultPaths section
| Field name (default value)                 | Description                                                         |
|--------------------------------------------|---------------------------------------------------------------------|
| scylla_directory (`/opt/scylladb`)         | Base directory where all scylla artifacts are installed on the node |
| scylla_directory_config (`/etc/scylla`)    | Location of scylla.yaml                                             |
| scylla_directory_configs (`/etc/scylla.d`) | Location of all generated configuration files, e.g. cpuset.conf     |                                          
| scylla_directory_var (`/var/lib/scylla`)   | Root storage directory                                              | 

### CQL section
Given CQL credentials will be used in order to fetch schema.

| Field name (default value)                                                    | Description                              |
|-------------------------------------------------------------------------------|------------------------------------------|
| user (`cassandra`)                                                            | CQL user name                            |
| password (`cassandra`)                                                        | CQL password                             |
| rpc_address (value of `rpc_address` field in scylla.yaml)                     | CQL RPC address                          |
| native_transport_port (value of `native_transport_port` field in scylla.yaml) | CQL native transport port                |
| use_ssl                                                                       | Whether to use SSL encryption with cqlsh |

`use_ssl` field can be set to any of the following values in order to enable SSL encryption with `cqlsh` (case insensitive):
* `1`
* `yes`
* `true`
* `on`

### \<Collector>|\<Analyzer> section
Every Collector or Analyzer can be skipped using `run` field.
In order to skip a corresponding Collector/Analyzer `run` field should have any of the following values (case insensitive):
* `0`
* `no`
* `false`
* `off`

Any other value or no value would result in executing the corresponding Collector/Analyzer. 

For example to skip `InfrastructureProviderCollector` collector one
can add the following section in the configuration file:

```
[InfrastructureProviderCollector]
run = no
```

or use the following command line option: `-sov InfrastructureProviderCollector,run,no`

Additional Analyzer/Collector specific parameters can be also provided as follows:

```
[SwapAnalyzer]
ram_swap_ratio = 3
```

### Per-collector/analyzer clarifications
#### InfrastructureProviderCollector
This collector is going to try to identify a CPU platform used by a VM and return it in a `data['cpu_platform']`
field. In case it is able to identify a known platform it would set one of the following platform names:

| Known Platform                  | Platform name string |
|---------------------------------|----------------------|
| GCP VMs with Intel Ice Lake     | "Intel Ice Lake"     |
| GCP VMs with Intel Cascade Lake | "Intel Cascade Lake" |
| AWS i3.metal VM                 | "Intel Broadwell"    | 
| AWS i4i VMs                     | "Intel Ice Lake"     |
| Azure Lsv2 VMs                  | "AMD EPIC Naples"    |
| Azure Lsv3 VMs                  | "Intel Ice Lake"     |

In case Scylla Doctor is not executed on one of the platforms above the `data['cpu_platform']` will be either set
to whatever CPU Platform is reported by a corresponding Cloud provider or set to `None`.

### Per-collector/analyzer parameters:
Below are parameters supported by selected Collectors/Analyzers.

#### DriverVersionAnalyzer
| Field name (default value) | Description                                                                                                                   |
|----------------------------|-------------------------------------------------------------------------------------------------------------------------------|
| minimum_version (`{}`)     | A key-value JSON with as key a driver type (e.g. Java, Python) and value the minimum allowed driver version (e.g. 3.2).       |
|                            | The minimum driver version is typically considered to be the driver version used in testing for the cluster's Scylla version. |
|                            | If any used client driver is below this minimum version, then it is outdated, and an error will be shown.                     |
| latest_version (`{}`)      | A key-value JSON with as key a driver type (e.g. Java, Go, Rust, etc.) and value the latest driver version that exists.       |
|                            | The latest driver version is the most up-to-date driver version that exists for this driver type.                             |
|                            | If any used client driver is below the latest version a warning will be shown.                                                |
| driver_api_endpoint        | The URL endpoint to use to retrieve minimum or latest driver versions from when not specified by the aforementioned fields.   |
|                            | By default this is 'https://version-api.ops.scylladb.com/driverInfo'                                                          |

The input JSON in the .ini file for either minimum_version or latest_version can be as follows, and must be indented properly.

```ini
minimum_version = {
    "Java" : "3.14.0",
    "Go": "3.45",
    "Python": "4",
    "CPP": "2.15.2",
    "CppRust": "1.0.0",
    "Rust": "0.5",
    }
```

#### ClientCQLTimeoutAnalyzer
Compares each connected CQL client's request timeout with the server-side request timeouts. The client value is
`query.defaults.request.timeout-ms` from the `DRIVER_CONFIG` STARTUP option that ScyllaDB drivers send on a
session's control connection and that Scylla exposes in `system.clients.client_options`; the server values come
from the in-memory `system.config`. The client timeout must be strictly greater than the largest server-side one,
otherwise the client gives up (and typically retries) while the coordinator is still working on the request.
Offenders are listed per application (user, driver, version, timeout) with the number of client hosts, not per host.
`SKIPPED` when no connected client reported a driver configuration (older driver, Scylla version without
`client_options`, or the session's control connection is on another node).
Options absent from `system.config` are skipped and the check runs on the remaining ones; a `WARNING` naming them is
added only when `server_timeouts` was set explicitly (a typo must not pass silently), since with the default list an
absent option is a Scylla version difference. `FAILED` when none of them exists. Service-level `timeout` overrides are not considered yet: a role
whose service level lowers the server-side timeout can be flagged although its client is configured correctly.
With Scylla's default server-side timeouts (maximum 10000 ms) the Java driver 4.x default request timeout of 2 s and
the Python driver default of 10 s fail this check by design: raise the client request timeout above the server-side ones.

| Field name (default value)                                                                                                                                                | Description                                                                                                                            |
|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------------------------|
| server_timeouts (`read_request_timeout_in_ms,write_request_timeout_in_ms,range_request_timeout_in_ms,counter_write_request_timeout_in_ms,cas_contention_timeout_in_ms,request_timeout_in_ms`) | Comma-separated `system.config` timeout options (ms) the client request timeout must exceed. `truncate_request_timeout_in_ms` (60 s) is left out by default. Options absent from `system.config` are skipped; a warning is added only when the list was set explicitly |

#### InfrastructureProviderCollector
| Field name (default value) | Description                                                               |
|----------------------------|---------------------------------------------------------------------------|
| timeout (`1`)              | Cloud Provider Metadata Server API access timeout                         |
| retries (`0`)              | Number of retries in case Cloud Provider Metadata Server API access fails |
| retry_interval (`0`)       | Delay in seconds between retries                                          |

#### MaintenanceEventsCollector
| Field name (default value) | Description                                                               |
|----------------------------|---------------------------------------------------------------------------|
| timeout (`1`)              | Cloud Provider Metadata Server API access timeout                         |
| retries (`0`)              | Number of retries in case Cloud Provider Metadata Server API access fails |
| retry_interval (`0`)       | Delay in seconds between retries                                          |

#### ScyllaLogsCollector 
| Field name (default value) | Description                                                                                                     |
|----------------------------|-----------------------------------------------------------------------------------------------------------------|
| since_date                 | Value that will be used with `--since` parameter of `journalctl`. By default `--since` is not going to be used. |

#### ScyllaManagerAgentLogsCollector
| Field name (default value) | Description                                                                                                     |
|----------------------------|-----------------------------------------------------------------------------------------------------------------|
| since_date                 | Value that will be used with `--since` parameter of `journalctl`. By default `--since` is not going to be used. |

#### SystemTabletsCollector
Collects tablet ownership from `system.tablets` into `data.tables` (one entry per keyspace/table with shared `table_id` / `base_table`, plus a `tablets` list of `last_token` / `replicas`). Skipped (not a failure) on Scylla versions predating tablets, where `system.tablets` does not exist. Fully masked from cluster drift comparison (tablet maps move under balancing).

| Field name (default value) | Description                                                                                                                                                                          |
|----------------------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| max_rows (`-1`)            | Maximum number of rows to collect from `system.tablets`. `-1` means no limit (collect all rows). The tablet map scales with #tables x tablet_count and can be large on busy clusters. |

#### LargePartitionsCellsRowsCollector
| Field name (default value) | Description                                                                                              |
|----------------------------|----------------------------------------------------------------------------------------------------------|
| max_rows (`-1`)            | Maximum number of rows to collect from each of the three tables. `-1` means no limit (collect all rows). |

#### DiskPerformanceExceededAnalyzer
| Field name (default value) | Description                                                                                                                     |
|----------------------------|-------------------------------------------------------------------------------------------------------------------------------|
| threshold (`0`)            | Accumulated time (microseconds) the IO demand may exceed a disk or an instance performance limit before a warning is issued. |

The analyzer reads the `performance_exceeded_*` counters from `NitroDetailedStatsCollector` (named `DiskPerformanceExceededCollector` in v1.14, update config sections and skip rules naming the old id). They are cumulative since the instance started (attach/boot), so any historical
exceedance keeps producing a warning on every subsequent run until a reboot or reattach. Raise `threshold` for
long-uptime production nodes if you only care about recent limit exceedance.

### SystemConfigCollector
| Field name (default value) | Description                                                       |
|----------------------------|-------------------------------------------------------------------|
| string_value_keys          | A coma-separated list of keys that have a string (non-JSON) value |


#### NICsCollector
| Field name (default value) | Description                                                                                                      |
|----------------------------|------------------------------------------------------------------------------------------------------------------|
| skip_nics                  | Comma-separated list of network interface names to omit from collection. Loopback and common virtual/tunnel interfaces (`lo`, `erspan0`, `gre0`, `gretap0`, `sit0`, `ip6tnl0`) are skipped by default; this option adds more. |

#### NICsAnalyzer
| Field name (default value)                                  | Description                                                                                                     |
|-------------------------------------------------------------|-----------------------------------------------------------------------------------------------------------------|
| speed (`10000`)                                             | Suggested minimum NIC speed in Mbps                                                                             |
| skip_nic_speed_check (`True` on AWS/GCP, `False` otherwise) | Skip NIC speed threshold check. Defaults to `True` on AWS and GCP (which don't expose link speed via `ethtool`) |

#### RAMAnalyzer
| Field name (default value)            | Description                                       |
|---------------------------------------|---------------------------------------------------|
| ram_minimum_total (`4194304`)         | Minimum recommended total RAM size in KB          |
| ram_minimum_per_lcore (`524288`)      | Minimum recommented RAM per CPU/hyperthread in KB |
| ram_recommended_total (`16777216`)    | Recommended total RAM in KB                       |
| ram_recommended_per_lcore (`4194304`) | Recommended RAM per CPU/hyper-thread in KB        |

#### ScyllaInternodeCompressionAnalyzer
| Field name (default value)      | Description                        |
|---------------------------------|------------------------------------|
| recommended_compression (`all`) | Recommended inter-node compression |

#### ScyllaServicesAnalyzer
Unless specified otherwise all following services must be both `active` and `enabled`:
* `scylla-server` or `scylla`
* `scylla-jmx`
* `node-exporter` or `scylla-node-exporter`
* `scylla-housekeeping-daily` or `scylla-housekeeping` (Scylla versions before 2026.4)
* `scylla-manager-agent`

| Field name (default value) | Description                                                                             |
|----------------------------|-----------------------------------------------------------------------------------------|
| skip_autostarts_check      | A coma-separated list of services that should be skipped in an enabled/auto-start check |
| disable_autostarts         | A coma-separated list of services that must NOT be enabled/auto-started                 |
| skip_active_check          | A coma-separated list of services that should be skipped in an active service check     |
| disable_active             | A coma-separated list of services that must be inactive                                 |

#### ScyllaSnitchAnalyzer
| Field name (default value) | Description                                                                                                                                                                                                                                          |
|----------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| check_provider_snitch      | Verify that a provider-specific snitch is used (e.g. GoogleCloudSnitch on GCE). This field's syntax is the same as of a `run` field. If a provider-specific snitch check is disabled a snitch is expected to be set to `GossipingPropertyFileSnitch` |

#### ScyllaSSTablesAnalyzer
| Field name (default value) | Description                                                                                                                                    |
|----------------------------|------------------------------------------------------------------------------------------------------------------------------------------------|
| recommended_format         | Expected SSTable format, as a regular expression matched at the start of each sstable name (e.g. `md\|me`); an invalid regular expression fails the analyzer. When set, takes priority over the value auto-detected from `system.config`. Defaults to `me` if neither is available. |

#### OSSupportAnalyzer
Checks that the host OS is listed as supported for the running ScyllaDB version. The matrix is
fetched from the docs site at runtime, so it always reflects the currently published OS support.

| Field name (default value) | Description                                                                                                                                                   |
|----------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------|
| os_support_url             | URL of the OS support matrix JSON. Default: `https://docs.scylladb.com/stable/_static/data/os-support.json`. Fetched at runtime. |

Status meanings: `SKIPPED` if the matrix cannot be fetched (air-gapped / no egress) or if the running ScyllaDB version has no entry in the matrix (e.g. an EOL release no longer tracked by the docs site); `FAILED` if the fetched matrix is malformed or the host OS is not listed for the running ScyllaDB version; `WARNING` if listed with restrictions (`*` suffix in the matrix); `PASSED` otherwise.

#### ScyllaSupportAnalyzer
| Field name (default value)            | Description                                 |
|---------------------------------------|---------------------------------------------|
| oss_minimum_version (`6.1`)           | Minimum supported OSS Scylla version        |
| enterprise_minimum_version (`2024.1`) | Minimum supported Enterprise Scylla version |

#### ScyllaUpdateAnalyzer
| Field name (default value) | Description                                                                                                                                                                                          |
|----------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| enterprise_latest_version  | Enterprise Scylla version that should be used as 'latest'. If not provided the current latest version will be used according to the output of https://repositories.scylladb.com/scylla/check_version |
| oss_latest_version         | OSS Scylla version that should be used as 'latest'. If not provided the current latest version will be used according to the output of https://repositories.scylladb.com/scylla/check_version        |

#### StorageRAMRatioAnalyzer
| Field name (default value) | Description                           |
|----------------------------|---------------------------------------|
| ratio (`105`)              | Maximum recommended Disk to RAM ratio |

#### SwapAnalyzer
This Analyzer will verify that the actual amount of swap is greater or equal to `min(swap_minimum_total, RAM/ram_swap_ratio)`

| Field name (default value)      | Description                           |
|---------------------------------|---------------------------------------|
| swap_minimum_total (`16777216`) | Minimum swap partition size in KB     |
| ram_swap_ratio (`3.0`)          | Recommended RAM to swap ratio (float) |  

#### CloudCPUPlatformAnalyzer
Checks if the current VM host has the expected CPU platform.
E.g. on GCP it can be "Intel Ice Lake".
The Analyzer status is going to be `SKIPPED` if `expected_cpu_platform` is not specified.

| Field name (default value) | Description                                                                                 |
|----------------------------|---------------------------------------------------------------------------------------------|
| expected_cpu_platform      | Expected CPU platform name as set by InfrastructureProviderCollector, e.g. "Intel Ice Lake" |

#### DisabledCompactionAnalyzer
| Field name (default value) | Description                                                                                                                |
|----------------------------|----------------------------------------------------------------------------------------------------------------------------|
| ignored_tables             | A comma-separated list of table or view names that should be ignored. A name must be in a `<Keyspace name>.<Table or view name>` form |

#### ZstdCompressionLevelAnalyzer
| Field name (default value) | Description                                                                                                                |
|----------------------------|----------------------------------------------------------------------------------------------------------------------------|
| max_recommended_level (`4`) | Maximum recommended ZSTD compression level; higher levels use slower compression strategies and may increase CPU usage    |
| ignored_tables             | Comma-separated names of tables or views to ignore in schema checks, in `<Keyspace>.<Table or view>` form                  |

#### PerftuneAnalyzer
| Field name (default value) | Description                                                                                              |
|----------------------------|----------------------------------------------------------------------------------------------------------|
| skip_files                 | A comma-separated list of file paths to skip when checking perftune-configured file values               |
| skip_sysctls               | A comma-separated list of sysctl parameter names to skip when checking perftune-configured sysctl values |

For example, to skip checking `/sys/block/sda/queue/scheduler`, `/sys/net/core/somaxconn` and `net.core.rps_sock_flow_entries`:

```
[PerftuneAnalyzer]
skip_files = /sys/block/sda/queue/scheduler, /sys/net/core/somaxconn
skip_sysctls = net.core.rps_sock_flow_entries
```

#### ScyllaConfigurationConsistencyAnalyzer
This analyzer performs two independent checks:

1. **Source validation** — every key present in `scylla.yaml` must have `source = config` in `system.config`; every key absent from `scylla.yaml` must have `source = default` or `source = internal`.
2. **Value validation** — every key present in `scylla.yaml` must have the same value in `system.config`. String values in `scylla.yaml` (e.g. `auto_bootstrap: "true"`, `native_transport_port_ssl: "9142"`) are converted to the `bool`, `integer`, `float` or `double` type reported by `system.config` before comparing, as Scylla does. Credential values (AWS access keys and session token, Azure client secret, LDAP bind password, KMIP password, initial superuser password hash, any other key ending in `password` or `passwd`) are redacted on both sides, so a credential changed in `scylla.yaml` but not yet applied is not reported; only whether it is set is compared.

| Field name (default value)      | Description                                                                                                  |
|---------------------------------|--------------------------------------------------------------------------------------------------------------|
| skip_source_validation_keys     | A comma-separated list of `system.config` keys to exclude from the **source** consistency check              |
| skip_persisted_validation_keys  | A comma-separated list of `system.config` keys to exclude from the **value** consistency check               |

Both fields accept surrounding whitespace around commas (e.g. `key1, key2` and `key1,key2` are equivalent).

When skip keys are configured, they are always listed in the analyzer output message — both on success and on failure — so the suppression is visible in reports:

```
Scylla configuration is consistent (keys skipped per configuration: ['some_config_key'])
```

Use these options when a known Scylla bug or deployment-specific condition causes a key to legitimately diverge, and you want to silence the false positive until the upstream issue is resolved.

For example, to suppress source and value checks for a specific key:

```
[ScyllaConfigurationConsistencyAnalyzer]
skip_source_validation_keys = some_config_key
skip_persisted_validation_keys = another_config_key, yet_another_key
```
