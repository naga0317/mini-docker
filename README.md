# mini-docker: educational container runtime in C

This is a Linux-only educational runtime. It demonstrates important mechanisms used by container runtimes, but it is **not Docker-compatible and not production secure**.

## Implemented

- `clone()` with new user, UTS, PID, mount, IPC and network namespaces.
- Parent-to-child UID/GID mapping. Container UID 0 maps to the invoking sudo user (`SUDO_UID`/`SUDO_GID`); direct root invocation maps to host UID/GID 65534.
- A startup gate so the parent can install UID/GID maps, network devices and cgroup limits before the child continues.
- Private mount propagation, bind-mounted rootfs, `pivot_root()`, detached old root, fresh `/proc` and tmpfs `/tmp`.
- A minimal `/dev` tmpfs with bind mounts for null, zero, random, urandom and tty when permitted.
- Network namespace with loopback. Optional host bridge/veth setup (`--network bridge`) using `iproute2`.
- Optional cgroup v2 memory, CPU and PID limits.
- Dropping Linux capabilities, `PR_SET_NO_NEW_PRIVS`, and a small seccomp denylist.
- Parent wait/exit-status handling, basic signal forwarding and host veth/cgroup cleanup.

## Not implemented / limitations

- No image format, pull/push, layer store, copy-on-write storage driver or Docker Engine API.
- No external network NAT or DNS setup. Bridge mode provides a host bridge connection; configure forwarding/NAT separately if internet access is required.
- No robust container init/reaper, restart policy, logs, attach/exec, volumes, port publishing or resource statistics.
- The seccomp policy is a small denylist, not a comprehensive allowlist. Capability and user-namespace behavior depends on the host kernel and configuration.
- cgroup controller delegation varies by Ubuntu/systemd configuration. Requested limits fail closed if the controller cannot be enabled.
- Device setup is best-effort; some user namespace/kernel combinations prohibit bind-mounting host device nodes.
- Network bridge setup assumes `mdbr0` and subnet `10.88.0.0/16` are unused. It changes host networking and requires root. Remove the bridge manually after testing if desired.
- Test only in a disposable Ubuntu VM. Do not run untrusted workloads with this code.

## Requirements

Ubuntu 24.04 or a reasonably recent Linux distribution with:

```bash
sudo apt update
sudo apt install -y build-essential debootstrap iproute2 util-linux
```

The host must permit user, PID, mount, IPC, UTS and network namespaces. Some WSL, CI and nested-container environments restrict these operations.

## Build

```bash
make
```

## Create an Ubuntu 24.04 rootfs

For an amd64 host:

```bash
sudo debootstrap --arch=amd64 noble ./rootfs http://archive.ubuntu.com/ubuntu/
```

Use the matching architecture for ARM64 (`--arch=arm64`).

## Run with isolated networking

```bash
sudo ./mini-docker run \
  --rootfs ./rootfs \
  --name demo \
  --hostname mini-box \
  --network none \
  -- /bin/bash
```

Inside:

```bash
hostname
echo "PID=$$"
ps -ef
ip link
```

`--network none` creates an isolated network namespace with loopback only.

## Run with a host bridge/veth

```bash
sudo ./mini-docker run \
  --rootfs ./rootfs \
  --name demo \
  --network bridge \
  -- /bin/bash
```

The runtime creates (if absent) bridge `mdbr0` at `10.88.0.1/16`, creates a veth pair, moves `eth0` into the container network namespace, and configures a per-container address. The host veth is removed when the container exits. The bridge remains. This does not configure NAT, DNS or internet forwarding.

Inspect host bridge:

```bash
ip addr show mdbr0
bridge link
```

Remove the bridge after all test containers have exited:

```bash
sudo ip link delete mdbr0
```

## Run with cgroup v2 limits

```bash
sudo ./mini-docker run \
  --rootfs ./rootfs \
  --name limited \
  --memory 512M \
  --cpus 0.5 \
  --pids 128 \
  -- /bin/bash
```

The runtime writes `memory.max`, `cpu.max` and `pids.max` under `/sys/fs/cgroup/mini-docker/`. If the host does not expose/delegate the requested controller, startup fails instead of silently ignoring the limit.

Check cgroup v2:

```bash
stat -fc %T /sys/fs/cgroup
cat /sys/fs/cgroup/cgroup.controllers
```

Expected filesystem type is `cgroup2fs`.

## Troubleshooting

- `clone (user namespaces may be disabled)`: check `kernel.unprivileged_userns_clone`, LSM policy and host restrictions. This runtime is launched with sudo but still requires kernel support for creating a user namespace.
- `write uid_map` / `write gid_map`: check user namespace policy and the `SUDO_UID`/`SUDO_GID` environment when using sudo.
- `enable ... controller`: cgroup v2 controllers may not be delegated/enabled by systemd. Run without resource flags to test namespace/rootfs functionality, or configure a delegated cgroup subtree.
- `ip command failed`: install iproute2. Bridge mode requires root and an unused `mdbr0`/`10.88.0.0/16` range.
- `pivot_root`: rootfs must be a valid Linux root filesystem with executable binaries and their dynamic libraries.
- `execvp`: ensure the command and its ELF interpreter/shared libraries exist inside rootfs.
- `ps`: the runtime mounts a new proc filesystem inside the new PID namespace. The rootfs must contain `/proc`.

## Security note

The user namespace maps container root to an unprivileged host identity, capabilities are dropped before executing the requested command, `no_new_privs` is set, and a small seccomp denylist is installed. These measures are educational and do not make the runtime safe for hostile workloads. Use a maintained runtime (Docker/containerd/Podman) for real isolation.
