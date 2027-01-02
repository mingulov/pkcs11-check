"""Real, importable child-probe modules (extracted from f-string subprocess scripts).

Side-effect-free at import as far as a PKCS#11 module goes: importing this package, or any
module in it, must never skip, raise on missing capability, or touch a PKCS#11 module. (Cf. the
acvp/aes eager-import collection crash.)

A process that runs a probe loads pytest only if something in it uses pytest.
"""

from pkcs11_check.core.lazy_pytest import load_pytest_on_first_use

load_pytest_on_first_use()
