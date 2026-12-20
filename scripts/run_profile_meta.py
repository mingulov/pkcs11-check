"""Run the explicitly reviewed provider-free Profile CI meta-test files."""

from __future__ import annotations

import argparse
import subprocess
import sys

_PORTABLE = (
    "tests/test_raw_constants.py",
    "tests/test_cli_selection_contract.py",
    "tests/test_config.py",
    "tests/test_test_selection.py",
    "tests/test_report_input_boundaries.py",
    "tests/test_report_digest_labels.py",
    "tests/test_inherit_mechanism_ratchet.py",
    "tests/test_profile_command.py",
    "tests/test_profile_inventory.py",
    "tests/test_profile_coverage.py",
    "tests/test_profile_mechanism_namespace.py",
    "tests/test_profile_cts_decrypt.py",
    "tests/test_profile_prerequisites.py",
    "tests/test_profile_gcm.py",
    "tests/test_profile_hmac.py",
    "tests/test_profile_digest_families.py",
    "tests/test_profile_symmetric.py",
    "tests/test_profile_rsa.py",
    "tests/test_profile_classical_signatures.py",
    "tests/test_profile_classical_roundtrip.py",
    "tests/test_profile_pq.py",
    "tests/test_profile_pq_vectors.py",
    "tests/test_profile_wheel_assets.py",
    "tests/test_profile_workflow_replay.py",
    "tests/test_profile_derivation_workflows.py",
    "tests/test_profile_public_derived_output.py",
    "tests/test_profile_public_key_derivation.py",
    "tests/test_profile_tls_master_dh.py",
    "tests/test_profile_ike_derivations.py",
    "tests/test_profile_encrypt_data_derivations.py",
    "tests/test_profile_key_transport.py",
    "tests/test_profile_rsa_transport.py",
    "tests/test_profile_authenticated_transport.py",
    "tests/test_profile_ordinary_aead_transport.py",
    "tests/test_profile_key_generation.py",
    "tests/test_profile_domain_parameter_generation.py",
    "tests/test_profile_key_agreement.py",
    "tests/test_profile_x942_agreement.py",
    "tests/test_profile_generated_x942.py",
    "tests/test_profile_generated_pkcs_dh.py",
    "tests/test_profile_montgomery_generation.py",
    "tests/test_profile_object_lifecycle.py",
    "tests/test_provider_profile_report.py",
    "tests/test_provider_profile_budget_report.py",
    "tests/test_characterization_native_counters.py",
    "tests/test_characterization_native_profile.py",
)
_PROFILE = (
    "tests/test_characterization_cases.py",
    "tests/test_characterization_digest_admission.py",
    "tests/test_characterization_disposable_crypto.py",
    "tests/test_characterization_disposable_workflows.py",
    "tests/test_characterization_mldsa_sign.py",
    "tests/test_characterization_profile_cli_owner_e2e.py",
    "tests/test_characterization_profile_receipt_cleanup.py",
    "tests/test_characterization_public_platform.py",
    "tests/test_characterization_public_pss_vectors.py",
    "tests/test_characterization_public_session.py",
    "tests/test_characterization_sp800_effect.py",
    "tests/test_characterization_suite.py",
    "tests/test_profile_budget.py",
    "tests/test_profile_disposable_admission.py",
    "tests/test_profile_native_shards.py",
    "tests/test_profile_user_auth_preflight.py",
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scope", choices=("profile", "portable"), default="profile")
    opts = parser.parse_args()
    files = _PORTABLE if opts.scope == "portable" else (*_PORTABLE, *_PROFILE)
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "--tb=short",
            "--timeout=60",
            "-o",
            "addopts=",
            *files,
        ],
        check=False,
    ).returncode


if __name__ == "__main__":
    raise SystemExit(main())
