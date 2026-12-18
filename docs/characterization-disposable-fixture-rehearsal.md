# Rehearse one synthetic disposable fixture

    pkcs11-check characterize --disposable --rehearse-fixture

This Linux diagnostic does not load or initialize a PKCS#11 provider. It
rejects module paths, slots, PINs, existing stores and all other arguments.
It runs one packaged inert pytest node through the same subprocess helper
used by the ordinary file runner. The real disposable cases remain held.

1. Create an empty mode-0700 temporary directory. Generate a fixed
   SoftHSM-shaped config and a new owner-only `tokens/` directory in it.
2. Seal a proof of both directory identities and the current namespaces.
   A fixed Python bootstrap process creates one inert record; no SoftHSM
   utility, token database, PKCS#11 library, network or PIN is consulted.
3. Run the fixed pytest node, with only a locale and disabled plugin
   autoload in the environment. It checks both inherited descriptors and
   the generated state, then writes a single matchable marker. Refuse replay,
   substituted directories, config changes and unexpected store contents.
4. Check that the intended store contains the marker and remove the
   temporary directory. A missing or failed handoff is an error, not a
   successful run. This produces no capability results.

## Boundary for a future owner-run SoftHSM adapter

The rehearsal is not a general library loader or proof of a network/mount
sandbox. A real adapter needs separately reviewed package and runtime
closure inputs. An owner-selected, supported platform package would need
its signature chain and exact module, provisioning executable and
recursive dynamic dependency bytes checked before loading. Verify the
static ELF dependency closure and materialize only the reviewed files as
read-only inputs; a filename, `PATH`, unchecked loader discovery, or a user
supplied token directory is not an admission credential.

Run the fixed adapter and test worker inside one reviewed isolated
instance exposing only that immutable closure and the newly created
writable store. The config must be generated solely for that instance, in
line with [SoftHSM's configuration model](https://github.com/softhsm/SoftHSMv2#configure).
Exclude host token directories, user and system PKCS#11 config, devices,
credential and agent state, network, and local service sockets. Any PINs
needed solely to bootstrap a new empty token must be generated for that
instance, not supplied or inherited, and not logged. Admit only the expected
freshly provisioned token and remove the writable tree on exit. None of
this is inferred from the synthetic proof or available as a bypass of the
current real-provider hold.
