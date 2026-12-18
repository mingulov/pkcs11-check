# Provider-free disposable transport check

Run the Linux diagnostic with no provider:

    pkcs11-check characterize --disposable --check-transport

It accepts only those two flags. A module, test selection, saved report, run
directory, or other option is refused. The command does not enable any of
the separate disposable cases; they remain available only for
provider-free listing and held before fixture setup during direct runs.

The diagnostic creates a private empty scratch directory and sends a sealed
one-use proof plus the directory descriptor to a fresh Python worker. The
proof binds the directory's device, inode and mount ID and the current mount,
network, PID, user, IPC and UTS namespace identities to one inert scope.
The child can only verify the proof and write one harmless mark to that same
directory. Substitution, namespace mismatch and reuse are errors. The
temporary directory is removed after the check.

The check needs a Linux kernel that supports sealed memfd and readable
procfs namespace and directory descriptor metadata, plus Python's Linux
`os.memfd_create`. Missing `fcntl` constant names in a Python build do not
prevent the check; both processes still check the actual kernel seals.
An unsupported host reports that the check is unavailable; it does not try
an unsealed or provider-backed path.

This checks parent-to-worker identity inside the environment where the
command runs. It does not establish that the environment is isolated,
authenticate a provider or token fixture, or transport real admission to
a native test worker. The ordinary and direct disposable execution guards
remain unchanged.
